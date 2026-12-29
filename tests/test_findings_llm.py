"""Tests for LLM output parsing, finding validation and deduplication."""

from __future__ import annotations

from app.analyzers.llm import (
    NullProvider,
    OllamaProvider,
    OpenRouterProvider,
    parse_llm_findings,
    resolve_provider,
    review_with_llm,
)
from app.analyzers.static_rules import scan_static_rules
from app.config import Settings
from app.diff_parser import DiffIndex, build_file_diff
from app.findings import (
    dedupe_findings,
    finalize_findings,
    overall_risk,
    severity_counts,
    validate_findings,
)
from app.models import Category, Finding, PRInfo, Severity, Source
from app.parsers.python_ast import analyze_python
from tests.conftest import FakeLLMProvider


def _index():
    patch = (
        "@@ -1,3 +1,4 @@\n"
        " line1\n"
        "-old\n"
        "+API_KEY = \"super-secret-value-123\"\n"
        "+print('hello')\n"
        " line4\n"
    )
    fd = build_file_diff({"filename": "app/config.py", "patch": patch})
    return DiffIndex([fd])


def _finding(**overrides) -> Finding:
    data = {
        "title": "Issue",
        "file_path": "app/config.py",
        "line": 2,
        "severity": Severity.medium,
        "category": Category.bug,
        "source": Source.llm,
        "sources": ["llm"],
        "rule_id": "llm",
        "explanation": "explanation",
        "suggestion": "suggestion",
        "evidence": "fabricated evidence",
    }
    data.update(overrides)
    return Finding(**data)


def test_parse_llm_findings_handles_fences_aliases_and_bad_items():
    text = """```json
    {"findings": [
      {"title": "Bug", "file_path": "a.py", "line": "12", "severity": "Moderate",
       "category": "Logic Bug", "cwe": "89", "confidence": 85,
       "explanation": "e", "suggestion": "s"},
      {"title": "No line", "file_path": "a.py", "severity": "high", "category": "bug"},
      {"title": "No file", "line": 3, "severity": "low"},
      {"file_path": "a.py", "line": 4, "severity": "weird", "category": "weird",
       "explanation": "fallback title from explanation"}
    ]}
    ```"""
    findings, ok = parse_llm_findings(text)
    assert ok
    assert len(findings) == 2
    first = findings[0]
    assert first.line == 12
    assert first.severity == Severity.medium
    assert first.category == Category.logic_error
    assert first.cwe == "CWE-89"
    assert first.confidence == 0.85
    assert first.source == Source.llm
    second = findings[1]
    assert second.title.startswith("fallback title")
    assert second.severity == Severity.medium  # unknown severity falls back to medium
    assert second.category == Category.bug


def test_parse_llm_findings_invalid_json_and_cap():
    assert parse_llm_findings("not json at all") == ([], False)
    assert parse_llm_findings('{"findings": "oops"}') == ([], False)
    many = {
        "findings": [
            {"title": f"T{i}", "file_path": "a.py", "line": i, "severity": "low", "category": "bug"}
            for i in range(1, 15)
        ]
    }
    import json

    findings, ok = parse_llm_findings(json.dumps(many), max_items=8)
    assert ok and len(findings) == 8


def test_validate_findings_drops_invalid_refs_and_redacts_secrets():
    index = _index()
    findings = [
        _finding(title="Valid", line=2),
        _finding(title="Outside hunk", line=99),
        _finding(title="Wrong file", file_path="other.py", line=1),
        _finding(title="Traversal", file_path="../app/config.py", line=1),
        _finding(
            title="Secret on line",
            line=2,
            contains_secret=False,
            explanation="contains super-secret-value-123 in text",
        ),
    ]
    result = validate_findings(findings, index)
    assert result.dropped == 3
    assert len(result.findings) == 2
    kept = result.findings[0]
    assert kept.line == 2
    assert kept.evidence == 'API_KEY = "[REDACTED]"'
    assert kept.contains_secret
    # LLM evidence is always replaced by the actual diff line content.
    assert kept.evidence != "fabricated evidence"
    second = result.findings[1]
    assert "super-secret-value-123" not in second.explanation
    assert "redacted" in second.evidence.lower() or "[REDACTED]" in second.evidence


def test_validate_findings_counts_llm_drops():
    index = _index()
    result = validate_findings([_finding(line=42)], index)
    assert result.dropped == 1
    assert result.dropped_llm == 1
    # A deleted (old-side only) line is not part of the new file and is dropped.
    patch = "@@ -1,3 +1,3 @@\n context\n-old-only\n+new-first\n+new-second\n"
    from app.diff_parser import DiffIndex as Idx

    fd = build_file_diff({"filename": "a.py", "patch": patch})
    idx = Idx([fd])
    assert idx.is_diff_line("a.py", 2) and idx.is_diff_line("a.py", 3)
    assert not idx.is_diff_line("a.py", 4)
    # Old line 2 was deleted; the new-side line 2 exists, so a line outside the
    # hunk (for example 9) must be rejected.
    assert validate_findings([_finding(title="Bad", file_path="a.py", line=9)], idx).dropped == 1


def test_dedupe_merges_same_line_sources_and_keeps_highest_severity():
    static = _finding(
        title="Hardcoded credential",
        line=2,
        severity=Severity.high,
        category=Category.security,
        cwe="CWE-798",
        source=Source.static_rule,
        sources=["static_rule"],
        rule_id="hardcoded-credential",
        contains_secret=True,
    )
    bandit = _finding(
        title="B105 hardcoded password string: Possible hardcoded password",
        line=2,
        severity=Severity.low,
        category=Category.security,
        cwe="CWE-798",
        source=Source.bandit,
        sources=["bandit"],
        rule_id="bandit-B105",
    )
    llm = _finding(
        title="Hardcoded password in configuration",
        line=2,
        severity=Severity.critical,
        category=Category.security,
        cwe="CWE-798",
        explanation="LLM explanation",
    )
    kept, merged = dedupe_findings([bandit, llm, static])
    assert merged == 2
    assert len(kept) == 1
    only = kept[0]
    assert only.severity == Severity.critical
    assert set(only.sources) == {"static_rule", "bandit", "llm"}
    assert only.contains_secret
    assert only.cwe == "CWE-798"


def test_dedupe_merges_tool_duplicate_a_few_lines_apart():
    static = _finding(
        title="Possible SQL injection", line=78, source=Source.static_rule,
        sources=["static_rule"], rule_id="sql-injection", cwe="CWE-89",
        category=Category.security, severity=Severity.high,
    )
    bandit = _finding(
        title="B608 hardcoded sql expressions: Possible SQL injection vector", line=75,
        source=Source.bandit, sources=["bandit"], rule_id="bandit-B608", cwe="CWE-89",
        category=Category.security, severity=Severity.medium,
    )
    kept, merged = dedupe_findings([static, bandit])
    assert merged == 1
    assert len(kept) == 1


def test_dedupe_merges_adjacent_same_family_findings():
    ast_finding = _finding(
        title="Subprocess call with shell=True", line=90, source=Source.ast,
        sources=["ast"], rule_id="command-injection", cwe="CWE-78",
        category=Category.security, severity=Severity.high,
    )
    static = _finding(
        title="Subprocess call with shell=True", line=91, source=Source.static_rule,
        sources=["static_rule"], rule_id="subprocess-shell-true", cwe="CWE-78",
        category=Category.security, severity=Severity.high,
    )
    kept, merged = dedupe_findings([ast_finding, static])
    assert merged == 1
    assert len(kept) == 1


def test_dedupe_merges_nearby_same_family_different_rules():
    ast_finding = _finding(
        title="Subprocess call with shell=True", line=13, source=Source.ast,
        sources=["ast"], rule_id="command-injection", cwe="CWE-78",
        category=Category.security, severity=Severity.high,
    )
    static = _finding(
        title="Subprocess call with shell=True", line=15, source=Source.static_rule,
        sources=["static_rule"], rule_id="subprocess-shell-true", cwe="CWE-78",
        category=Category.security, severity=Severity.high,
    )
    kept, merged = dedupe_findings([ast_finding, static])
    assert merged == 1
    assert len(kept) == 1


def test_dedupe_does_not_merge_distinct_findings():
    findings = [
        _finding(
            title="SQL injection in query A", line=2, source=Source.static_rule,
            sources=["static_rule"], rule_id="sql-injection-1", cwe="CWE-89",
            category=Category.security, severity=Severity.high,
        ),
        _finding(
            title="SQL injection in query B", line=4, source=Source.static_rule,
            sources=["static_rule"], rule_id="sql-injection-1", cwe="CWE-89",
            category=Category.security, severity=Severity.high,
        ),
        _finding(
            title="Bare except clause catches everything", line=2, source=Source.ast,
            sources=["ast"], rule_id="bare-except", cwe="CWE-396",
            category=Category.error_handling, severity=Severity.medium,
        ),
    ]
    kept, merged = dedupe_findings(findings)
    assert merged == 0
    assert len(kept) == 3


def test_dedupe_merges_llm_line_off_by_one_with_matching_family():
    static = _finding(
        title="Possible SQL injection", line=2, source=Source.static_rule,
        sources=["static_rule"], rule_id="sql-injection", cwe="CWE-89",
        category=Category.security, severity=Severity.high,
    )
    llm = _finding(
        title="SQL query built from user input", line=3, source=Source.llm,
        sources=["llm"], rule_id="llm", cwe="CWE-89",
        category=Category.security, severity=Severity.high,
    )
    kept, merged = dedupe_findings([llm, static])
    assert merged == 1
    assert len(kept) == 1
    assert set(kept[0].sources) == {"static_rule", "llm"}


def test_dedupe_merges_tool_overlap_between_ruff_bandit_and_ast():
    patch = "@@ -1,1 +1,1 @@\n+    eval(user_input)\n"
    fd = build_file_diff({"filename": "app/x.py", "patch": patch})
    from app.diff_parser import DiffIndex as Idx

    findings = scan_static_rules([fd]) + analyze_python(
        "eval(user_input)\n", "app/x.py", {1: "eval(user_input)"}
    )
    validated = validate_findings(findings, Idx([fd])).findings
    kept, merged = dedupe_findings(validated)
    assert len(validated) == 2  # static rule + AST both detect eval
    assert merged == 1
    assert len(kept) == 1
    assert set(kept[0].sources) == {"static_rule", "ast"}


def test_finalize_ids_are_unique_and_sorted():
    findings = [
        _finding(title="Low issue", line=2, severity=Severity.low),
        _finding(title="Critical issue", line=2, severity=Severity.critical),
        _finding(title="Critical issue", line=2, severity=Severity.critical),
    ]
    final = finalize_findings(findings)
    assert [f.severity for f in final] == [Severity.critical, Severity.critical, Severity.low]
    assert len({f.id for f in final}) == 3
    assert severity_counts(final) == {"critical": 2, "high": 0, "medium": 0, "low": 1}
    assert overall_risk(final) == "critical"
    assert overall_risk([]) == "none"


def test_llm_path_remap_does_not_accept_traversal():
    patch = "@@ -1,1 +1,1 @@\n+eval(x)\n"
    fd = build_file_diff({"filename": "app/users.py", "patch": patch})
    index = DiffIndex([fd])
    payload = (
        '{"findings": [{"title": "Bad", "file_path": "../app/users.py", '
        '"line": 1, "severity": "high", "category": "bug"}]}'
    )
    provider = FakeLLMProvider(default=payload)
    pr = PRInfo(
        owner="acme", repo="demo", number=1, url="https://github.com/acme/demo/pull/1"
    )
    outcome = review_with_llm(
        provider, Settings(_env_file=None, llm_max_files=1), pr, [fd], index, []
    )
    assert outcome.findings[0].file_path == "../app/users.py"
    assert validate_findings(outcome.findings, index).dropped == 1


def test_resolve_provider_choices():
    p, note = resolve_provider(Settings(_env_file=None, llm_provider="none"))
    assert isinstance(p, NullProvider) and "disabled" in note

    p, note = resolve_provider(Settings(_env_file=None, llm_provider="openrouter", openrouter_api_key=None))
    assert isinstance(p, NullProvider) and "OPENROUTER_API_KEY" in note

    p, note = resolve_provider(
        Settings(_env_file=None, llm_provider="openrouter", openrouter_api_key="test-key")
    )
    assert isinstance(p, OpenRouterProvider) and p.available() and note == ""

    p, note = resolve_provider(Settings(_env_file=None, llm_provider="bogus"))
    assert isinstance(p, NullProvider) and "Unknown" in note

    ollama = OllamaProvider(Settings(_env_file=None, ollama_model="demo-model"))
    assert ollama.name == "ollama" and not ollama.remote and ollama.model == "demo-model"
