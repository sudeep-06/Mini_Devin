"""Finding validation, source-reference verification, deduplication and IDs."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.diff_parser import DiffIndex
from app.embeddings import Similarity
from app.models import (
    CATEGORY_FAMILY,
    SEVERITY_RANK,
    Finding,
    Severity,
    Source,
)
from app.redaction import extract_secret_values, has_secret, redact_text, redact_values
from app.utils import jaccard, stable_id, tokenize, truncate

_CWE_RE = re.compile(r"^CWE-\d{1,4}$")

CWE_FAMILIES: dict[str, str] = {
    "CWE-798": "secret",
    "CWE-89": "sql-injection",
    "CWE-95": "code-injection",
    "CWE-78": "command-injection",
    "CWE-79": "xss",
    "CWE-502": "deserialization",
    "CWE-295": "tls",
    "CWE-328": "weak-hash",
    "CWE-327": "weak-hash",
    "CWE-377": "insecure-tempfile",
    "CWE-338": "weak-random",
    "CWE-732": "permissions",
    "CWE-489": "debug-mode",
    "CWE-352": "csrf",
    "CWE-396": "bare-except",
    "CWE-390": "swallowed-exception",
    "CWE-1041": "duplicate-code",
    "CWE-829": "dependency-url",
}


def family_for_cwe(cwe: str | None) -> str | None:
    if not cwe:
        return None
    return CWE_FAMILIES.get(cwe.strip().upper())


def rule_family(rule_id: str | None) -> str | None:
    if not rule_id:
        return None
    rid = rule_id.strip().lower()
    if not rid or rid == "llm" or rid.startswith("llm-"):
        return None
    if rid in {"missing-test", "missing-test-file"}:
        return "missing-tests"
    return rid


def _family(finding: Finding) -> str | None:
    return family_for_cwe(finding.cwe) or rule_family(finding.rule_id)


@dataclass
class ValidationResult:
    findings: list[Finding] = field(default_factory=list)
    dropped: int = 0
    dropped_llm: int = 0


def validate_findings(findings: list[Finding], index: DiffIndex) -> ValidationResult:
    """Drop findings whose file path or line is not part of the PR diff.

    Evidence is always replaced with the real diff line content, and secrets are
    redacted from every text field.
    """
    result = ValidationResult()
    for finding in findings:
        path = index.resolve_path(finding.file_path)
        if path is None or not index.is_diff_line(path, finding.line):
            result.dropped += 1
            if finding.source == Source.llm:
                result.dropped_llm += 1
            continue
        actual = index.content(path, finding.line)
        line_has_secret = finding.contains_secret or has_secret(actual)
        evidence = redact_text(actual).strip() if line_has_secret else actual.strip()
        secret_values = extract_secret_values(actual) if line_has_secret else []

        def clean(text: str, values: list[str] = secret_values) -> str:
            out = redact_text(text or "")
            return redact_values(out, values) if values else out

        cwe = finding.cwe
        if cwe:
            cwe = cwe.strip().upper()
            if not cwe.startswith("CWE-") and cwe.isdigit():
                cwe = f"CWE-{cwe}"
            if not _CWE_RE.match(cwe):
                cwe = None
        sources = list(dict.fromkeys([*(finding.sources or []), finding.source.value]))
        result.findings.append(
            finding.model_copy(
                update={
                    "file_path": path,
                    "evidence": truncate(evidence, 500),
                    "title": truncate(clean(finding.title.strip()) or "Issue", 200),
                    "explanation": truncate(clean((finding.explanation or "").strip()), 2000),
                    "suggestion": truncate(clean((finding.suggestion or "").strip()), 1500),
                    "cwe": cwe,
                    "sources": sources,
                    "contains_secret": line_has_secret,
                }
            )
        )
    return result


_SOURCE_PRIORITY = {
    Source.static_rule: 0,
    Source.ast: 0,
    Source.treesitter: 0,
    Source.ruff: 0,
    Source.bandit: 0,
    Source.gitleaks: 0,
    Source.heuristic: 1,
    Source.llm: 2,
}


def _can_merge(a: Finding, b: Finding, similarity: Similarity | None = None) -> bool:
    if a.file_path != b.file_path:
        return False
    if CATEGORY_FAMILY.get(a.category.value) != CATEGORY_FAMILY.get(b.category.value):
        return False
    dist = abs(a.line - b.line)
    fa, fb = _family(a), _family(b)
    title_sim = jaccard(tokenize(a.title), tokenize(b.title))
    has_llm = Source.llm in (a.source, b.source) or "llm" in (a.sources + b.sources)
    tool_involved = any(
        s in (a.source, b.source) or s in (a.sources + b.sources)
        for s in (Source.bandit, Source.ruff, Source.gitleaks)
    )
    if dist == 0:
        if fa and fb and fa == fb:
            return True
        if title_sim >= 0.45:
            return True
        # Two deterministic detectors on the same line in a non-security
        # category describe the same construct (for example Ruff B006 and the
        # AST mutable-default rule).
        if (
            not has_llm
            and a.rule_id != b.rule_id
            and a.category.value != "security"
        ):
            return True
    elif dist == 1:
        # Adjacent lines merge when they share an issue family, or when an LLM
        # line reference is clearly close to another finding.
        if fa and fb and fa == fb:
            return True
        if has_llm and title_sim >= 0.6:
            return True
    elif dist <= 3:
        # Different detectors often point a few lines from each other for the
        # same defect (for example a call line and its shell=True argument, or
        # Bandit B608 next to our SQL rule).
        if fa and fb and fa == fb and (
            tool_involved
            or (not has_llm and a.rule_id != b.rule_id and a.cwe == b.cwe)
        ):
            return True
    else:
        return False
    if dist > 1:
        return False
    if similarity is not None and has_llm and title_sim >= 0.25:
            try:
                text_a = f"{a.title}. {a.explanation}"[:600]
                text_b = f"{b.title}. {b.explanation}"[:600]
                # 0.70 cleanly separates MiniLM paraphrases of the same defect
                # (~0.74) from unrelated findings (~0.0). Trigram fallback rarely
                # reaches this value, so it stays conservative.
                if similarity.similarity(text_a, text_b) >= 0.70:
                    return True
            except Exception:
                return False
    return False


def _merge(a: Finding, b: Finding) -> Finding:
    def rank(f: Finding) -> tuple[int, int, float]:
        return (SEVERITY_RANK[f.severity.value], _SOURCE_PRIORITY.get(f.source, 1), -f.confidence)

    keep, other = (a, b) if rank(a) <= rank(b) else (b, a)
    sources: list[str] = []
    for s in [*keep.sources, *other.sources, keep.source.value, other.source.value]:
        if s and s not in sources:
            sources.append(s)
    updates: dict[str, object] = {
        "sources": sources,
        "confidence": max(keep.confidence, other.confidence),
    }
    if not keep.cwe and other.cwe:
        updates["cwe"] = other.cwe
    if keep.contains_secret or other.contains_secret:
        updates["contains_secret"] = True
    if len(other.explanation) > len(keep.explanation):
        updates["explanation"] = other.explanation
    if len(other.suggestion) > len(keep.suggestion):
        updates["suggestion"] = other.suggestion
    return keep.model_copy(update=updates)


def dedupe_findings(
    findings: list[Finding], similarity: Similarity | None = None
) -> tuple[list[Finding], int]:
    """Merge findings that describe the same issue at (nearly) the same location."""
    ordered = sorted(
        findings,
        key=lambda f: (
            SEVERITY_RANK[f.severity.value],
            _SOURCE_PRIORITY.get(f.source, 1),
            f.file_path,
            f.line,
        ),
    )
    kept: list[Finding] = []
    merged = 0
    for finding in ordered:
        target = next((i for i, k in enumerate(kept) if _can_merge(k, finding, similarity)), None)
        if target is None:
            kept.append(finding)
        else:
            kept[target] = _merge(kept[target], finding)
            merged += 1
    return kept, merged


def finalize_findings(findings: list[Finding], limit: int = 150) -> list[Finding]:
    """Sort findings, assign stable unique IDs and cap the total number."""
    ordered = sorted(
        findings,
        key=lambda f: (
            SEVERITY_RANK[f.severity.value],
            f.file_path,
            f.line,
            f.title.lower(),
        ),
    )[:limit]
    seen: set[str] = set()
    out: list[Finding] = []
    for finding in ordered:
        base = stable_id(finding.file_path, finding.line, finding.category.value, finding.title.lower())
        fid = base
        counter = 2
        while fid in seen:
            fid = f"{base}-{counter}"
            counter += 1
        seen.add(fid)
        out.append(finding.model_copy(update={"id": fid}))
    return out


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {severity.value: 0 for severity in Severity}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def category_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.category.value] = counts.get(finding.category.value, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def overall_risk(findings: list[Finding]) -> str:
    if not findings:
        return "none"
    worst = min(findings, key=lambda f: SEVERITY_RANK[f.severity.value])
    return worst.severity.value


# Re-exported for convenience in tests and callers.
__all__ = [
    "ValidationResult",
    "validate_findings",
    "dedupe_findings",
    "finalize_findings",
    "severity_counts",
    "category_counts",
    "overall_risk",
    "family_for_cwe",
    "rule_family",
]
