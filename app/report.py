"""Review report construction and Markdown/JSON export."""

from __future__ import annotations

import re

from app.findings import severity_counts
from app.models import (
    SEVERITY_ORDER,
    SEVERITY_RANK,
    Category,
    Finding,
    LLMInfo,
    MissingTestNote,
    PRInfo,
    ReviewReport,
)
from app.utils import truncate


def build_summary(
    pr: PRInfo, findings: list[Finding], files_analyzed: int, llm: LLMInfo
) -> str:
    title = truncate(" ".join((pr.title or "").split()), 80)
    head = f"Reviewed PR #{pr.number} in {pr.owner}/{pr.repo}"
    if title:
        head += f' ("{title}")'
    head += f". {files_analyzed} file(s) were analyzed."
    if findings:
        counts = severity_counts(findings)
        worst = min(findings, key=lambda f: SEVERITY_RANK[f.severity.value])
        body = (
            f" Found {len(findings)} issue(s): {counts['critical']} critical, "
            f"{counts['high']} high, {counts['medium']} medium, {counts['low']} low."
            f" Highest-priority finding: {worst.title} ({worst.file_path}:{worst.line})."
        )
    else:
        body = " No issues were detected by the enabled analyzers."
    if llm.used:
        tail = f" LLM review: {llm.provider}" + (f" ({llm.model})" if llm.model else "") + "."
    else:
        tail = " LLM review was not used; results come from deterministic analyzers."
        if llm.note:
            tail += f" ({llm.note})"
    return head + body + tail


def build_improvements(findings: list[Finding], notes: list[MissingTestNote]) -> list[str]:
    recs: list[str] = []

    def add(text: str) -> None:
        if text not in recs:
            recs.append(text)

    if any(f.category == Category.security for f in findings):
        add(
            "Resolve all critical and high security findings before merge, and add a "
            "regression test for each one."
        )
    if any(f.contains_secret for f in findings):
        add(
            "Remove exposed secrets from the branch, rotate them, and purge them from git "
            "history if they were already pushed."
        )
    if any(f.category in {Category.error_handling, Category.runtime_error} for f in findings):
        add(
            "Handle errors explicitly. Catch specific exceptions, log them, and avoid hiding "
            "failures with pass."
        )
    if any(f.category in {Category.bug, Category.logic_error} for f in findings):
        add("Add regression tests that reproduce each reported bug before you fix it.")
    if any(f.category == Category.code_quality for f in findings):
        add("Refactor duplicated or overly complex code so it is easier to test and maintain.")
    if any(f.category == Category.dependency for f in findings):
        add("Pin dependencies and use a lock file for reproducible builds.")
    if notes:
        names = sorted({s for n in notes for s in n.symbols})
        if names:
            add("Add tests for the changed code: " + ", ".join(names[:8]) + ".")
        else:
            add("Add tests for the changed code, including edge cases and error paths.")
    if not recs:
        add(
            "No blocking issues were found. Add tests for new behavior and keep the diff "
            "small and focused."
        )
    if findings:
        add("Re-run the review after the fixes and confirm every finding is resolved or explained.")
    return recs[:7]


def _inline(text: str) -> str:
    return " ".join((text or "").split())


def _cell(text: str) -> str:
    return _inline(text).replace("|", "\\|")


def _finding_markdown(finding: Finding) -> list[str]:
    out: list[str] = []
    out.append(f"### [{finding.severity.value.upper()}] {_inline(finding.title)}")
    out.append("")
    out.append(f"- **Location:** `{finding.file_path}:{finding.line}`")
    if finding.code_owners:
        out.append("- **Code owners:** " + ", ".join(finding.code_owners))
    meta = f"- **Category:** `{finding.category.value}`"
    if finding.cwe:
        meta += f" | **CWE:** `{finding.cwe}`"
    meta += f" | **Confidence:** {finding.confidence:.2f}"
    out.append(meta)
    detected = ", ".join(f"`{s}`" for s in finding.sources) or f"`{finding.source.value}`"
    line = f"- **Detected by:** {detected}"
    if finding.rule_id:
        line += f" | **Rule:** `{finding.rule_id}`"
    out.append(line)
    out.append("")
    out.append(f"**Explanation:** {_inline(finding.explanation) or '_No explanation provided._'}")
    out.append("")
    out.append("**Evidence:**")
    out.append("")
    evidence = finding.evidence or ""
    longest_run = max((len(run) for run in re.findall(r"`+", evidence)), default=0)
    fence = "`" * max(4, longest_run + 1)
    out.append(fence)
    out.extend(evidence.splitlines() or [""])
    out.append(fence)
    out.append("")
    suggestion = _inline(finding.suggestion) or "_Review this line and apply the safer pattern._"
    out.append(f"**Suggested fix:** {suggestion}")
    return out


def generate_markdown(report: ReviewReport) -> str:
    """Render the full review report as Markdown."""
    pr = report.pr
    lines: list[str] = []
    a = lines.append

    a("# Mini Devin Code Review Report")
    a("")
    a(f"- **Review ID:** `{report.id}`")
    a(f"- **Repository:** `{pr.owner}/{pr.repo}`")
    a(f"- **Pull Request:** [#{pr.number}]({pr.html_url or pr.url}) - {_inline(pr.title) or '(no title)'}")
    a(f"- **Author:** {_inline(pr.author) or 'unknown'}")
    a(f"- **Commit:** `{pr.head_sha[:12] or 'n/a'}` on `{pr.head_ref or 'n/a'}` -> base `{pr.base_sha[:12] or 'n/a'}`")
    a(f"- **Generated:** {report.created_at}")
    a(f"- **Duration:** {report.stats.duration_ms / 1000:.2f} s")
    a(f"- **Overall risk:** **{report.overall_risk.upper()}**")
    a("")

    a("## Overall Summary")
    a("")
    a(_inline(report.summary))
    a("")
    a("| Severity | Count |")
    a("|---|---|")
    for sev in SEVERITY_ORDER:
        a(f"| {sev.capitalize()} | {report.counts.get(sev, 0)} |")
    a(f"| **Total** | **{len(report.findings)}** |")
    a("")

    for sev in SEVERITY_ORDER:
        items = report.by_severity(sev)
        a(f"## {sev.capitalize()} Findings ({len(items)})")
        a("")
        if not items:
            a("_None._")
            a("")
            continue
        for finding in items:
            lines.extend(_finding_markdown(finding))
            a("")

    security = report.security_findings()
    a(f"## Security Findings ({len(security)})")
    a("")
    if security:
        a("| Severity | Location | CWE | Finding | Detected by |")
        a("|---|---|---|---|---|")
        for f in security:
            detected = ", ".join(f.sources) or f.source.value
            a(
                f"| {f.severity.value} | `{_cell(f.file_path)}:{f.line}` | {f.cwe or '-'} | "
                f"{_cell(f.title)} | {_cell(detected)} |"
            )
    else:
        a("_No security findings._")
    a("")

    a(f"## Missing Test Recommendations ({len(report.missing_test_recommendations)})")
    a("")
    if report.missing_test_recommendations:
        for note in report.missing_test_recommendations:
            symbols = ", ".join(f"`{s}`" for s in note.symbols) if note.symbols else "changed code"
            a(f"- `{note.file_path}:{note.line}` - {symbols}. {_inline(note.reason)}")
    else:
        a("_No missing-test gaps were detected by the heuristics._")
    a("")

    a(f"## Code Owner Reviewers ({len(report.suggested_reviewers)})")
    a("")
    if report.suggested_reviewers:
        a("Suggested reviewers from CODEOWNERS: " + ", ".join(report.suggested_reviewers))
    else:
        a("_No CODEOWNERS routing was applied._")
    a("")

    a("## Suggested Improvements")
    a("")
    if report.improvements:
        for item in report.improvements:
            a(f"- {_inline(item)}")
    else:
        a("- None.")
    a("")

    a("## Analyzers and Limits")
    a("")
    for name, status in sorted(report.tools.items()):
        a(f"- **{name}:** {status}")
    llm_line = (
        f"- **LLM:** provider={report.llm.provider}, model={report.llm.model or 'n/a'}, "
        f"used={str(report.llm.used).lower()}"
    )
    if report.llm.note:
        llm_line += f" - {_inline(report.llm.note)}"
    a(llm_line)
    stats = report.stats
    a(
        f"- **Files:** {stats.files_changed} changed, {stats.files_analyzed} analyzed, "
        f"+{stats.additions}/-{stats.deletions}"
    )
    a(
        f"- **Pipeline:** {stats.raw_findings} raw findings -> {stats.dropped_invalid} dropped "
        f"(invalid references) -> {stats.merged_duplicates} merged (duplicates) -> "
        f"{len(report.findings)} final"
    )
    if report.skipped_files:
        a("")
        a("### Skipped Files")
        a("")
        for skipped in report.skipped_files:
            a(f"- `{skipped.path}` - {_inline(skipped.reason)}")
    if report.warnings:
        a("")
        a("### Warnings")
        a("")
        for warning in report.warnings:
            a(f"- {_inline(warning)}")
    a("")
    a("---")
    a(
        "_Findings are validated against the PR diff. Deterministic analyzers have higher "
        "confidence; LLM findings and heuristics need human review before you act on them._"
    )
    return "\n".join(lines) + "\n"


def generate_json(report: ReviewReport) -> str:
    """Render the full review report as pretty-printed JSON."""
    return report.model_dump_json(indent=2)
