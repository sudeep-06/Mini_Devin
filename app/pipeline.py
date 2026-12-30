"""Review pipeline: 13-step orchestration from PR URL to final report."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

from app.analyzers.heuristics import (
    scan_dependencies,
    scan_duplicate_code,
    scan_missing_tests,
)
from app.analyzers.llm import LLMProvider, resolve_provider, review_with_llm
from app.analyzers.static_rules import scan_static_rules
from app.analyzers.tools import run_external_tools
from app.codeowners import CODEOWNERS_LOCATIONS, owners_for_path, parse_codeowners
from app.config import Settings, get_settings
from app.diff_parser import DiffIndex, build_file_diff
from app.embeddings import Similarity
from app.findings import (
    category_counts,
    dedupe_findings,
    finalize_findings,
    overall_risk,
    severity_counts,
    validate_findings,
)
from app.github_client import GitHubClient, GitHubError
from app.models import (
    FileDiff,
    Finding,
    LLMInfo,
    PRInfo,
    ReviewReport,
    ReviewStats,
    SkippedFile,
)
from app.parsers.common import CodeUnit
from app.parsers.python_ast import analyze_python, parse_python_units
from app.parsers.treesitter import parse_js_units
from app.redaction import has_secret, redact_text
from app.report import build_improvements, build_summary
from app.storage import Storage
from app.utils import (
    JS_LANGUAGES,
    InvalidInputError,
    parse_github_url,
    safe_rel_path,
    stable_id,
    truncate,
)


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _build_pr_info(raw: dict[str, Any], parsed_owner: str, parsed_repo: str,
                   parsed_number: int, canonical_url: str) -> PRInfo:
    user = raw.get("user") if isinstance(raw.get("user"), dict) else {}
    base = raw.get("base") if isinstance(raw.get("base"), dict) else {}
    head = raw.get("head") if isinstance(raw.get("head"), dict) else {}
    return PRInfo(
        owner=parsed_owner,
        repo=parsed_repo,
        number=_as_int(raw.get("number"), parsed_number) or parsed_number,
        title=truncate(str(raw.get("title") or ""), 300),
        author=str(user.get("login") or ""),
        url=canonical_url,
        html_url=str(raw.get("html_url") or canonical_url),
        state=str(raw.get("state") or "open"),
        draft=bool(raw.get("draft")),
        base_ref=str(base.get("ref") or ""),
        head_ref=str(head.get("ref") or ""),
        base_sha=str(base.get("sha") or ""),
        head_sha=str(head.get("sha") or ""),
        body=truncate(str(raw.get("body") or ""), 4000),
        changed_files=_as_int(raw.get("changed_files")),
        additions=_as_int(raw.get("additions")),
        deletions=_as_int(raw.get("deletions")),
        created_at=str(raw["created_at"]) if raw.get("created_at") else None,
        updated_at=str(raw["updated_at"]) if raw.get("updated_at") else None,
    )


def _redact_diffs_for_report(diffs: list[FileDiff]) -> list[FileDiff]:
    """Return copies of diffs with secret-like values redacted for display/storage."""
    out: list[FileDiff] = []
    for diff in diffs:
        patch = redact_text(diff.patch) if diff.patch else diff.patch
        hunks = []
        for hunk in diff.hunks:
            lines = [
                line.model_copy(update={"content": redact_text(line.content)})
                if has_secret(line.content)
                else line
                for line in hunk.lines
            ]
            hunks.append(hunk.model_copy(update={"lines": lines}))
        out.append(diff.model_copy(update={"patch": patch, "hunks": hunks}))
    return out


class ReviewPipeline:
    """Runs all analysis steps for one pull request and stores the report."""

    def __init__(
        self,
        settings: Settings | None = None,
        github: GitHubClient | None = None,
        llm_provider: LLMProvider | None = None,
        storage: Storage | None = None,
        similarity: Similarity | None = None,
    ):
        self.settings = settings or get_settings()
        self._github = github
        self._llm_provider = llm_provider
        self.storage = storage if storage is not None else Storage(self.settings.database_path)
        self.similarity = similarity or Similarity(
            self.settings.enable_embeddings, self.settings.embedding_model
        )

    def run(self, pr_url: str) -> ReviewReport:
        started = time.perf_counter()
        settings = self.settings
        parsed = parse_github_url(pr_url)
        if parsed.kind != "pr" or parsed.number is None:
            raise InvalidInputError(
                "Provide a GitHub Pull Request URL, for example "
                "https://github.com/owner/repo/pull/123."
            )
        warnings: list[str] = []
        skipped: list[SkippedFile] = []

        # Steps 2-4: retrieve PR metadata, diff and changed files.
        own_client = self._github is None
        github = self._github or GitHubClient(settings)
        codeowner_rules = []
        codeowners_path = ""
        try:
            raw_pr = github.get_pull(parsed.owner, parsed.repo, parsed.number)
            pr = _build_pr_info(
                raw_pr, parsed.owner, parsed.repo, parsed.number, parsed.url
            )
            # Optional CODEOWNERS routing from the PR head (or base) commit.
            codeowners_ref = pr.head_sha or pr.base_sha
            if codeowners_ref:
                for candidate in CODEOWNERS_LOCATIONS:
                    try:
                        text = github.get_file_text(
                            parsed.owner, parsed.repo, candidate, codeowners_ref
                        )
                    except GitHubError as exc:
                        if exc.status_code != 404:
                            warnings.append(
                                f"Could not fetch {candidate}: {exc.message}"
                            )
                        continue
                    if text and text.strip():
                        codeowner_rules = parse_codeowners(text)
                        codeowners_path = candidate
                        break
            entries, files_truncated = github.list_pull_files(
                parsed.owner, parsed.repo, parsed.number, settings.max_changed_files
            )
            if files_truncated:
                warnings.append(
                    f"The PR has more than {settings.max_changed_files} changed files; only the "
                    f"first {settings.max_changed_files} were retrieved."
                )

            diffs: list[FileDiff] = []
            total_patch_chars = 0
            seen_paths: set[str] = set()
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                fd = build_file_diff(entry, settings.max_patch_chars_per_file)
                if not safe_rel_path(fd.path):
                    skipped.append(SkippedFile(path=truncate(fd.path, 120), reason="Unsafe file path."))
                    continue
                if fd.path in seen_paths:
                    continue
                seen_paths.add(fd.path)
                if fd.is_binary:
                    skipped.append(SkippedFile(path=fd.path, reason="Binary file."))
                    diffs.append(fd)
                    continue
                if fd.truncated:
                    warnings.append(
                        f"Patch for {fd.path} was truncated at {settings.max_patch_chars_per_file} characters."
                    )
                if total_patch_chars + len(fd.patch) > settings.max_diff_chars:
                    skipped.append(
                        SkippedFile(path=fd.path, reason="Diff size budget exceeded.")
                    )
                    continue
                total_patch_chars += len(fd.patch)
                if fd.status != "removed" and not fd.patch:
                    skipped.append(
                        SkippedFile(
                            path=fd.path,
                            reason="No diff available (file too large, renamed without changes, or binary).",
                        )
                    )
                diffs.append(fd)

            index = DiffIndex(diffs)
            analyzable = [
                d for d in diffs if d.status != "removed" and not d.is_binary and d.hunks
            ]

            # Step 5: retrieve source context for changed files at head commit.
            context: dict[str, str] = {}
            fetch_candidates = sorted(analyzable, key=lambda d: -d.additions)
            for fd in fetch_candidates[: settings.max_fetch_files]:
                if not pr.head_sha:
                    break
                try:
                    text = github.get_file_text(parsed.owner, parsed.repo, fd.path, pr.head_sha)
                except GitHubError as exc:
                    warnings.append(f"Could not fetch context for {fd.path}: {exc.message}")
                    text = None
                if not text or not text.strip():
                    skipped.append(
                        SkippedFile(
                            path=fd.path,
                            reason="Source context not fetched (missing, binary, or over size limit).",
                        )
                    )
                    continue
                context[fd.path] = text
            if len(fetch_candidates) > settings.max_fetch_files:
                warnings.append(
                    f"Source context was fetched for the {settings.max_fetch_files} files with the "
                    "most additions; other files were analyzed from their diffs only."
                )
            for fd in diffs:
                if fd.path in context:
                    fd.content_available = True
        finally:
            if own_client:
                github.close()

        # Step 6: parse changed code (Python AST, JS/TS Tree-sitter).
        all_findings: list[Finding] = []
        units_by_file: dict[str, list[CodeUnit]] = {}
        for fd in analyzable:
            content = context.get(fd.path)
            if content is None:
                continue
            if fd.language == "python":
                units, tree = parse_python_units(content)
                units_by_file[fd.path] = units
                all_findings.extend(
                    analyze_python(
                        content, fd.path, index.added_lines(fd.path), units=units, tree=tree
                    )
                )
            elif fd.language in JS_LANGUAGES:
                units_by_file[fd.path] = parse_js_units(content, fd.language)

        # Step 7: deterministic rules, external tools, heuristics.
        if settings.static_rule_scan:
            all_findings.extend(scan_static_rules(diffs, context))

        all_findings.extend(scan_duplicate_code(diffs, units_by_file))
        all_findings.extend(scan_dependencies(diffs))
        missing_test_findings, missing_test_notes = scan_missing_tests(
            diffs, units_by_file, context
        )
        all_findings.extend(missing_test_findings)

        tools: dict[str, str] = {}
        if settings.run_external_tools:
            tool_findings, tool_status, tool_warnings = run_external_tools(
                diffs, context, settings
            )
            all_findings.extend(tool_findings)
            tools.update(tool_status)
            warnings.extend(tool_warnings)
        else:
            tools.update({"ruff": "disabled", "bandit": "disabled", "gitleaks": "disabled"})

        # Step 8: LLM contextual review (optional).
        llm_note = ""
        if self._llm_provider is not None:
            provider: LLMProvider = self._llm_provider
        else:
            provider, llm_note = resolve_provider(settings)
        if getattr(provider, "name", "none") != "none":
            outcome = review_with_llm(
                provider, settings, pr, diffs, index, all_findings
            )
            all_findings.extend(outcome.findings)
            warnings.extend(outcome.warnings)
            llm_info = outcome.info
            if llm_note and llm_info.used:
                llm_info.note = llm_note
        else:
            llm_info = LLMInfo(
                provider="none",
                model=None,
                used=False,
                note=llm_note or "No LLM provider configured.",
            )

        raw_count = len(all_findings)

        # Step 10-11: validate references against the diff, then remove duplicates.
        validation = validate_findings(all_findings, index)
        if validation.dropped:
            extra = (
                f" ({validation.dropped_llm} from the LLM)" if validation.dropped_llm else ""
            )
            warnings.append(
                f"Dropped {validation.dropped} finding(s) that did not match the PR diff{extra}."
            )
        deduped, merged_count = dedupe_findings(validation.findings, self.similarity)
        threshold = settings.min_confidence
        # Security findings are never hidden by the threshold: a low-confidence
        # security warning still needs human review.
        confident = [
            f for f in deduped
            if f.confidence >= threshold or f.category.value == "security"
        ]
        low_confidence = len(deduped) - len(confident)
        if low_confidence:
            warnings.append(
                f"Removed {low_confidence} finding(s) below the confidence threshold "
                f"({threshold:.2f})."
            )
        findings = finalize_findings(confident)
        # Step 12: tag findings and reviewers with CODEOWNERS owners.
        suggested_reviewers: list[str] = []
        if codeowner_rules:
            for finding in findings:
                owners = owners_for_path(codeowner_rules, finding.file_path)
                if owners:
                    finding.code_owners = owners
            for diff in diffs:
                if diff.status == "removed":
                    continue
                for owner in owners_for_path(codeowner_rules, diff.path):
                    if owner not in suggested_reviewers:
                        suggested_reviewers.append(owner)
            suggested_reviewers = suggested_reviewers[:20]
            tools["codeowners"] = f"loaded ({codeowners_path})"
        else:
            tools["codeowners"] = "not found"
        # Record the similarity backend actually used during deduplication.
        tools["embeddings"] = self.similarity.status

        # Step 9, 12: classify and build the report.
        counts = severity_counts(findings)
        cats = category_counts(findings)
        risk = overall_risk(findings)
        duration_ms = int((time.perf_counter() - started) * 1000)
        review_id = (
            f"rev-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-"
            f"{stable_id(pr.url, pr.head_sha, time.time_ns())[:6]}"
        )
        stats = ReviewStats(
            files_changed=pr.changed_files or len(diffs),
            files_analyzed=len(analyzable),
            additions=sum(d.additions for d in diffs),
            deletions=sum(d.deletions for d in diffs),
            raw_findings=raw_count,
            dropped_invalid=validation.dropped,
            merged_duplicates=merged_count,
            duration_ms=duration_ms,
        )
        summary = build_summary(pr, findings, len(analyzable), llm_info)
        improvements = build_improvements(findings, missing_test_notes)
        report = ReviewReport(
            id=review_id,
            pr=pr,
            summary=summary,
            overall_risk=risk,
            counts=counts,
            category_counts=cats,
            findings=findings,
            missing_test_recommendations=missing_test_notes,
            improvements=improvements,
            suggested_reviewers=suggested_reviewers,
            files=_redact_diffs_for_report(diffs),
            skipped_files=skipped,
            tools=tools,
            llm=llm_info,
            warnings=list(dict.fromkeys(warnings)),
            stats=stats,
        )

        # Step 13: persist for the dashboard / API.
        self.storage.save_report(report)
        return report

