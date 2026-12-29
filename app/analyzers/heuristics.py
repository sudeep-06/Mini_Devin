"""Heuristics: missing tests, duplicated logic across units, dependency hygiene."""

from __future__ import annotations

import re
from collections import defaultdict

from app.models import (
    Category,
    FileDiff,
    Finding,
    MissingTestNote,
    Severity,
    Source,
)
from app.parsers.common import CodeUnit
from app.utils import CODE_LANGUAGES, truncate

_OTHER_CODE_LANGUAGES = {
    "go", "java", "ruby", "rust", "c", "cpp", "csharp", "php", "kotlin", "swift",
}

# Paths that hold examples, demos, fixtures or deliberately vulnerable sample code.
# These files are not expected to ship with unit tests.
_NON_PRODUCTION_SEGMENTS = {
    "example", "examples", "sample", "samples", "demo", "demos", "demo_project",
    "vulnerability-examples", "testdata", "test-data", "fixtures", "testenv",
    "pr-test", "docs", "doc", "vulnerable", "vulnerable-app", "vuln",
}


def _is_non_production_path(path: str) -> bool:
    parts = [p.lower() for p in path.replace("\\", "/").split("/") if p]
    if not parts:
        return False
    if any(part in _NON_PRODUCTION_SEGMENTS for part in parts[:-1]):
        return True
    base = parts[-1]
    return base in _NON_PRODUCTION_SEGMENTS or "vulnerable" in base or "vuln" in base


def _is_source_package_path(path: str) -> bool:
    """Return True when the file is in a package with a ``src/`` layout."""
    parts = [p.lower() for p in path.replace("\\", "/").split("/") if p]
    return "src" in parts[:-1]


def _added_map(diff: FileDiff) -> dict[int, str]:
    out: dict[int, str] = {}
    for hunk in diff.hunks:
        for line in hunk.lines:
            if line.kind == "add" and line.new_line is not None:
                out[line.new_line] = line.content
    return out


def scan_missing_tests(
    diffs: list[FileDiff],
    units_by_file: dict[str, list[CodeUnit]],
    context: dict[str, str],
) -> tuple[list[Finding], list[MissingTestNote]]:
    """Find changed code units that no changed or existing test file references."""
    findings: list[Finding] = []
    notes: list[MissingTestNote] = []
    test_diffs = [d for d in diffs if d.is_test and d.status != "removed"]
    test_text_parts: list[str] = []
    for diff in test_diffs:
        test_text_parts.append(context.get(diff.path, ""))
        test_text_parts.extend(_added_map(diff).values())
    test_text = "\n".join(test_text_parts)
    test_files_changed = bool(test_diffs)

    for diff in diffs:
        if diff.status == "removed" or diff.is_binary or diff.is_test:
            continue
        if diff.language not in CODE_LANGUAGES:
            continue
        added = _added_map(diff)
        if not added:
            continue
        units = units_by_file.get(diff.path, [])
        changed_units = [
            u for u in units
            if u.intersects(added) and not u.name.startswith("anonymous_")
        ]
        if not changed_units:
            # Non-Python/JS files can still have changed logic without parsed units.
            if (
                diff.language in _OTHER_CODE_LANGUAGES
                and len(added) >= 5
                and not test_files_changed
                and not _is_non_production_path(diff.path)
            ):
                line = min(added)
                notes.append(
                    MissingTestNote(
                        file_path=diff.path,
                        line=line,
                        symbols=[],
                        reason="Code changed without any test file changes in this PR.",
                        test_files_changed=False,
                    )
                )
                findings.append(
                    Finding(
                        title=f"No test changes for code changes in {diff.path.rsplit('/', 1)[-1]}",
                        file_path=diff.path,
                        line=line,
                        severity=Severity.low,
                        category=Category.missing_test,
                        cwe=None,
                        source=Source.heuristic,
                        sources=[Source.heuristic.value],
                        rule_id="missing-test-file",
                        confidence=0.4,
                        explanation=(
                            f"{len(added)} added line(s) change logic in {diff.path}, and the "
                            "pull request does not change any test file."
                        ),
                        suggestion="Add tests that cover the new or changed behavior, including error paths.",
                    )
                )
            continue

        untested: list[CodeUnit] = []
        for unit in changed_units:
            pattern = re.compile(r"\b" + re.escape(unit.name) + r"\b")
            if not pattern.search(test_text):
                untested.append(unit)
        if not untested:
            continue
        # A missing-test finding is only reliable when the PR changes no test file
        # at all and the changed file is production code. When tests change, the
        # author covered the work; literal name matching misses indirect tests.
        emit_finding = (
            not test_files_changed
            and not _is_non_production_path(diff.path)
            and _is_source_package_path(diff.path)
        )
        # De-duplicate method names inside the same class.
        names: list[str] = []
        for unit in untested:
            label = f"{unit.parent}.{unit.name}" if unit.parent else unit.name
            if label not in names:
                names.append(label)
        first = untested[0]
        line = first.preferred_line(added) or min(added)
        listed = truncate(", ".join(names[:5]), 160)
        more = f" and {len(names) - 5} more" if len(names) > 5 else ""
        notes.append(
            MissingTestNote(
                file_path=diff.path,
                line=line,
                symbols=names[:20],
                reason=(
                    "Changed units are not referenced by any changed or existing test file."
                    if test_files_changed
                    else "No test file changes in this PR reference these units."
                ),
                test_files_changed=test_files_changed,
            )
        )
        if not emit_finding:
            continue
        findings.append(
            Finding(
                title=truncate(f"Missing tests for {listed}{more}", 200),
                file_path=diff.path,
                line=line,
                severity=Severity.low,
                category=Category.missing_test,
                cwe=None,
                source=Source.heuristic,
                sources=[Source.heuristic.value],
                rule_id="missing-test",
                confidence=0.55,
                explanation=(
                    f"The PR changes {listed}{more} in {diff.path}, but no changed or existing "
                    "test file references these names. Untested behavior can regress silently. "
                    "This PR does not change any test file."
                ),
                suggestion=(
                    f"Add unit tests for {listed}{more}. Cover the happy path, edge cases, "
                    "and error handling."
                ),
            )
        )
    return findings, notes


def scan_duplicate_code(
    diffs: list[FileDiff],
    units_by_file: dict[str, list[CodeUnit]],
) -> list[Finding]:
    """Find duplicated unit bodies in non-Python code (Python is handled by AST)."""
    findings: list[Finding] = []
    groups: dict[str, list[tuple[str, CodeUnit]]] = defaultdict(list)
    added_by_file: dict[str, dict[int, str]] = {}
    for diff in diffs:
        if diff.status == "removed" or diff.is_binary or diff.language == "python":
            continue
        added = _added_map(diff)
        added_by_file[diff.path] = added
        for unit in units_by_file.get(diff.path, []):
            if unit.kind == "class" or not unit.body_hash or unit.statement_count < 3:
                continue
            if unit.name.startswith("anonymous_"):
                continue
            groups[unit.body_hash].append((diff.path, unit))
    reported = 0
    for group in groups.values():
        if len(group) < 2 or reported >= 8:
            continue
        for path, unit in group:
            if reported >= 8:
                break
            added = added_by_file.get(path, {})
            if not unit.intersects(added):
                continue
            other = next(
                (
                    (p, u)
                    for p, u in group
                    if (p, u.start_line) != (path, unit.start_line)
                    and (p != path or u.name != unit.name)
                ),
                None,
            )
            if other is None:
                continue
            other_path, other_unit = other
            line = unit.preferred_line(added)
            if line is None:
                continue
            other_ref = (
                f"`{other_unit.name}` ({other_path}:{other_unit.start_line})"
                if other_path != path
                else f"`{other_unit.name}` (line {other_unit.start_line})"
            )
            findings.append(
                Finding(
                    title=truncate(f"Duplicated logic in `{unit.name}` and `{other_unit.name}`", 200),
                    file_path=path,
                    line=line,
                    severity=Severity.medium,
                    category=Category.code_quality,
                    cwe="CWE-1041",
                    source=Source.heuristic,
                    sources=[Source.heuristic.value],
                    rule_id="duplicate-code",
                    confidence=0.6,
                    explanation=(
                        f"`{unit.name}` has the same normalized body as {other_ref}. "
                        "A fix in one copy can be missed in the other."
                    ),
                    suggestion="Extract the shared logic into one helper and call it from both places.",
                )
            )
            reported += 1
            break
    return findings


_REQ_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-\[\]]*(?:\s*[<>=!~;@].*)?$")


def scan_dependencies(diffs: list[FileDiff]) -> list[Finding]:
    """Flag newly added Python dependencies that are not pinned to a version."""
    findings: list[Finding] = []
    for diff in diffs:
        if diff.status == "removed" or diff.is_binary:
            continue
        base = diff.path.rsplit("/", 1)[-1].lower()
        is_requirements = base.startswith("requirements") and base.endswith(".txt")
        is_pyproject = base == "pyproject.toml"
        if not (is_requirements or is_pyproject):
            continue
        for line_no, content in sorted(_added_map(diff).items()):
            text = content.split(" #", 1)[0].strip()
            if not text or text.startswith(("#", "-", "[")):
                continue
            if is_requirements:
                low = text.lower()
                if low.startswith(("http://", "git+http://", "git://")):
                    findings.append(
                        Finding(
                            title="Dependency installed over insecure HTTP",
                            file_path=diff.path,
                            line=line_no,
                            severity=Severity.medium,
                            category=Category.dependency,
                            cwe="CWE-829",
                            source=Source.heuristic,
                            sources=[Source.heuristic.value],
                            rule_id="insecure-dependency-url",
                            confidence=0.65,
                            explanation=(
                                "The dependency URL uses plain HTTP or git://, so the package "
                                "can be swapped in transit."
                            ),
                            suggestion="Use HTTPS and pin the dependency to a commit hash or version.",
                        )
                    )
                    continue
                if low.startswith(("https://", "git+https://", "git+ssh://", "file:")):
                    continue
                if not _REQ_NAME_RE.match(text):
                    continue
                name_part = re.split(r"[<>=!~;\s\[]", text, maxsplit=1)[0]
                if not name_part or name_part.lower() in {"setuptools", "wheel", "pip"}:
                    continue
                if "==" not in text and "@" not in text:
                    findings.append(
                        Finding(
                            title=f"Unpinned dependency `{name_part}`",
                            file_path=diff.path,
                            line=line_no,
                            severity=Severity.low,
                            category=Category.dependency,
                            cwe=None,
                            source=Source.heuristic,
                            sources=[Source.heuristic.value],
                            rule_id="unpinned-dependency",
                            confidence=0.5,
                            explanation=(
                                f"`{name_part}` is added without an exact version pin. "
                                "A new release can change or break the build without a code change."
                            ),
                            suggestion="Pin the package to an exact version (for example `==1.2.3`) or use a lock file.",
                        )
                    )
            elif is_pyproject:
                m = re.match(r'^([A-Za-z0-9_.\-]+)\s*=\s*"([^"]+)"', text)
                if m and m.group(1).lower() in {"version", "requires-python"}:
                    continue
                if re.search(r'^\s*["\'][A-Za-z0-9_.\-]+\s*(?:[<>=!~].*)?["\'],?\s*$', text):
                    dep = text.strip().strip(",").strip("\"'")
                    if dep and "==" not in dep and "@" not in dep and not dep.startswith("http"):
                        name_part = re.split(r"[<>=!~;\s\[]", dep, maxsplit=1)[0]
                        findings.append(
                            Finding(
                                title=f"Unpinned dependency `{name_part}`",
                                file_path=diff.path,
                                line=line_no,
                                severity=Severity.low,
                                category=Category.dependency,
                                cwe=None,
                                source=Source.heuristic,
                                sources=[Source.heuristic.value],
                                rule_id="unpinned-dependency",
                                confidence=0.45,
                                explanation=(
                                    f"`{name_part}` is listed without an exact version pin."
                                ),
                                suggestion="Pin the dependency with `==` or use a lock file.",
                            )
                        )
    return findings
