"""External static analysis tool runners: Ruff, Bandit and Gitleaks.

All tools run on copies of changed files inside a temporary directory. The
repository is never cloned and no analyzed code is executed. The built-in
static rules remain active when a tool is not installed.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from app.config import Settings
from app.models import Category, FileDiff, Finding, Severity, Source
from app.redaction import redact_text
from app.utils import find_tool, is_test_path, safe_rel_path, truncate

MAX_SANDBOX_FILES = 100

# Gitleaks scans a directory at one time. Large PRs are split into bounded chunks
# so one slow file cannot time out the whole secret scan.
GITLEAKS_CHUNK_FILES = 8
GITLEAKS_CHUNK_BYTES = 150_000

_TOOL_ENV_KEEP = ("PATH", "SYSTEMROOT", "TMPDIR", "TEMP", "TMP")


@dataclass
class ToolResult:
    findings: list[Finding] = field(default_factory=list)
    status: str = "skipped"  # ok | not_installed | skipped | error | timeout
    note: str = ""


def tool_availability(settings: Settings) -> dict[str, str]:
    """Return install status for each external analyzer tool."""
    return {
        name: "installed" if find_tool(name, configured) else "not_installed"
        for name, configured in (
            ("ruff", settings.ruff_bin),
            ("bandit", settings.bandit_bin),
            ("gitleaks", settings.gitleaks_bin),
        )
    }


def _tool_env(sandbox_root: str) -> dict[str, str]:
    env = {key: os.environ[key] for key in _TOOL_ENV_KEEP if key in os.environ}
    env["HOME"] = sandbox_root
    env["LANG"] = "C.UTF-8"
    return env


def _write_sandbox(root: str, files: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    """Write changed files into the sandbox.

    Returns (written absolute paths by relative path, skipped relative paths).
    """
    written: dict[str, str] = {}
    skipped: list[str] = []
    root_path = Path(root).resolve()
    for rel, content in files.items():
        if len(written) >= MAX_SANDBOX_FILES:
            skipped.append(rel)
            continue
        if not safe_rel_path(rel):
            skipped.append(rel)
            continue
        target = (root_path / rel).resolve()
        try:
            target.relative_to(root_path)
        except ValueError:
            skipped.append(rel)
            continue
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8", errors="replace")
        except OSError:
            skipped.append(rel)
            continue
        written[rel] = str(target)
    return written, skipped


def _rel_from_sandbox(filename: str, sandbox_root: str) -> str | None:
    if not filename:
        return None
    root = Path(sandbox_root).resolve()
    p = Path(filename)
    if p.is_absolute():
        try:
            rel = p.resolve().relative_to(root)
        except (ValueError, OSError):
            return None
        return rel.as_posix()
    rel = os.path.normpath(filename).replace("\\", "/")
    if rel.startswith("../") or rel == "..":
        return None
    return rel


# --------------------------------------------------------------------- Ruff
def _ruff_classify(code: str, message: str) -> tuple[Severity, Category, str]:
    """Return (severity, category, suggestion) for a Ruff rule code."""
    low = (message or "").lower()
    if code.startswith(("E9", "F9")):
        return Severity.high, Category.bug, "Fix the syntax or parse error so the file loads."
    if code in {"F821", "F822", "F823", "F831"}:
        return (
            Severity.high,
            Category.bug,
            "Define the name or import it before use; this raises NameError at runtime.",
        )
    if code == "F811":
        return Severity.medium, Category.bug, "Remove the duplicate definition or rename it."
    if code == "E722":
        return (
            Severity.medium,
            Category.error_handling,
            "Catch specific exceptions instead of a bare `except:`.",
        )
    if code in {"F401", "F841", "F842"}:
        return Severity.low, Category.code_quality, "Remove the unused import or variable."
    if code.startswith("B") and code != "B":
        if code == "B904":
            return (
                Severity.low,
                Category.error_handling,
                "Use `raise ... from err` to keep the original traceback context.",
            )
        if code == "B006":
            return (
                Severity.medium,
                Category.bug,
                "Replace the mutable default argument with None and create the object inside the function.",
            )
        if "loop" in low and "closure" in low:
            return (
                Severity.medium,
                Category.bug,
                "Bind the loop variable with a default argument so each function keeps its own value.",
            )
        return Severity.medium, Category.bug, "Fix the bug-prone pattern reported by Ruff."
    if code.startswith(("E7", "W", "E1", "E2", "E3", "F5", "F6", "ISC", "UP")):
        return Severity.low, Category.code_quality, "Clean up the code-quality issue reported by Ruff."
    if code.startswith("F"):
        return Severity.medium, Category.bug, "Fix the problem reported by Ruff."
    return Severity.low, Category.code_quality, "Fix the problem reported by Ruff."


def run_ruff(new_files: dict[str, str], sandbox_root: str, settings: Settings) -> ToolResult:
    binary = find_tool("ruff", settings.ruff_bin)
    if not binary:
        return ToolResult(status="not_installed", note="ruff is not installed; skipped (built-in rules still ran).")
    targets = [p for p in new_files if p.endswith((".py", ".pyi"))]
    if not targets:
        return ToolResult(status="skipped")
    cmd = [
        binary, "check", "--output-format", "json", "--no-cache", "--isolated",
        "--select", "E,F,W,B", "--ignore", "E501,B008", *targets,
    ]
    try:
        proc = subprocess.run(
            cmd, cwd=sandbox_root, capture_output=True, text=True,
            timeout=settings.tool_timeout_seconds, env=_tool_env(sandbox_root), check=False,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(status="timeout", note="ruff timed out; skipped.")
    except OSError:
        return ToolResult(status="error", note="ruff could not be started; skipped.")
    if proc.returncode not in (0, 1):
        detail = redact_text((proc.stderr or proc.stdout or "").strip())
        return ToolResult(status="error", note=f"ruff failed: {truncate(detail, 200)}")
    try:
        items = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError:
        return ToolResult(status="error", note="ruff returned invalid JSON; skipped.")
    findings: list[Finding] = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        rel = _rel_from_sandbox(str(item.get("filename") or ""), sandbox_root)
        if not rel or not safe_rel_path(rel):
            continue
        loc = item.get("location") or {}
        try:
            line_no = int(loc.get("row") or 0)
        except (TypeError, ValueError):
            line_no = 0
        if line_no < 1:
            continue
        code = str(item.get("code") or "RUFF")
        if code in _RUFF_STYLE_SKIP:
            # Trailing whitespace and final-newline warnings are pure formatting noise.
            continue
        message = str(item.get("message") or "").strip()
        severity, category, suggestion = _ruff_classify(code, message)
        url = item.get("url")
        if url:
            suggestion = f"{suggestion} Reference: {url}"
        findings.append(
            Finding(
                title=truncate(f"{code}: {message}", 200),
                file_path=rel,
                line=line_no,
                severity=severity,
                category=category,
                cwe=None,
                source=Source.ruff,
                sources=[Source.ruff.value],
                rule_id=f"ruff-{code}",
                confidence=0.8,
                explanation=f"Ruff ({code}) reported: {message}",
                suggestion=suggestion,
            )
        )
    return ToolResult(findings=findings, status="ok")


# ------------------------------------------------------------------- Bandit
_BANDIT_CWE: dict[str, str] = {
    "B101": "", "B102": "CWE-95", "B103": "CWE-732", "B105": "CWE-798",
    "B106": "CWE-798", "B107": "CWE-798", "B108": "CWE-377", "B110": "CWE-390",
    "B112": "CWE-390", "B201": "CWE-489", "B301": "CWE-502", "B302": "CWE-502",
    "B303": "CWE-328", "B307": "CWE-95", "B311": "CWE-338", "B312": "CWE-319",
    "B324": "CWE-328", "B501": "CWE-295", "B602": "CWE-78", "B603": "",
    "B604": "CWE-78", "B605": "CWE-78", "B606": "", "B607": "", "B608": "CWE-89",
    "B609": "CWE-78", "B610": "CWE-89", "B611": "CWE-89", "B701": "CWE-79",
    "B702": "CWE-79", "B703": "CWE-79", "B614": "CWE-502", "B615": "",
    "B413": "CWE-327", "B505": "CWE-327", "B704": "CWE-79", "B506": "CWE-502",
}
# Bandit rules that are too noisy for a low-false-positive review.
_BANDIT_SKIP = {"B101", "B403", "B404", "B104", "B110", "B603", "B607"}
_RUFF_STYLE_SKIP = {"W291", "W292", "W293", "W391", "B028"}
_BANDIT_TEST_SKIP = {"B105", "B106", "B107", "B108", "B301", "B610", "B614"}
_BANDIT_SEVERITY = {
    "HIGH": Severity.high, "MEDIUM": Severity.medium, "LOW": Severity.low,
    "UNDEFINED": Severity.low,
}
_BANDIT_CONFIDENCE = {"HIGH": 0.85, "MEDIUM": 0.65, "LOW": 0.45, "UNDEFINED": 0.4}


def run_bandit(new_files: dict[str, str], sandbox_root: str, settings: Settings) -> ToolResult:
    binary = find_tool("bandit", settings.bandit_bin)
    if not binary:
        return ToolResult(status="not_installed", note="bandit is not installed; skipped (built-in rules still ran).")
    targets = [p for p in new_files if p.endswith((".py", ".pyi"))]
    if not targets:
        return ToolResult(status="skipped")
    cmd = [binary, "-f", "json", "-q", *targets]
    try:
        proc = subprocess.run(
            cmd, cwd=sandbox_root, capture_output=True, text=True,
            timeout=settings.tool_timeout_seconds, env=_tool_env(sandbox_root), check=False,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(status="timeout", note="bandit timed out; skipped.")
    except OSError:
        return ToolResult(status="error", note="bandit could not be started; skipped.")
    if proc.returncode not in (0, 1):
        detail = redact_text((proc.stderr or proc.stdout or "").strip())
        return ToolResult(status="error", note=f"bandit failed: {truncate(detail, 200)}")
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return ToolResult(status="error", note="bandit returned invalid JSON; skipped.")
    results = data.get("results") if isinstance(data, dict) else None
    findings: list[Finding] = []
    for item in results if isinstance(results, list) else []:
        if not isinstance(item, dict):
            continue
        rel = _rel_from_sandbox(str(item.get("filename") or ""), sandbox_root)
        if not rel or not safe_rel_path(rel):
            continue
        try:
            line_no = int(item.get("line_number") or 0)
        except (TypeError, ValueError):
            line_no = 0
        if line_no < 1:
            continue
        test_id = str(item.get("test_id") or "B000")
        if test_id in _BANDIT_SKIP:
            # Import blacklist warnings and bind-all hints are too noisy to report.
            continue
        if test_id == "B101" and is_test_path(rel):
            # assert statements are normal in test files.
            continue
        if test_id in _BANDIT_TEST_SKIP and is_test_path(rel):
            # Dummy passwords in test files are normal.
            continue
        test_name = str(item.get("test_name") or "bandit").replace("_", " ")
        issue_text = str(item.get("issue_text") or "").strip().rstrip(".")
        raw_sev = str(item.get("issue_severity") or "LOW").upper()
        raw_conf = str(item.get("issue_confidence") or "LOW").upper()
        severity = _BANDIT_SEVERITY.get(raw_sev, Severity.low)
        cwe = _BANDIT_CWE.get(test_id) or None
        category = Category.error_handling if test_id in {"B110", "B112"} else Category.security
        more_info = str(item.get("more_info") or "").strip()
        suggestion = (
            f"Apply the Bandit guidance for {test_id}. See {more_info}"
            if more_info
            else f"Review the {test_name} pattern and use the safe alternative."
        )
        findings.append(
            Finding(
                title=truncate(f"{test_id} {test_name}: {issue_text}", 200),
                file_path=rel,
                line=line_no,
                severity=severity,
                category=category,
                cwe=cwe,
                source=Source.bandit,
                sources=[Source.bandit.value],
                rule_id=f"bandit-{test_id}",
                confidence=_BANDIT_CONFIDENCE.get(raw_conf, 0.5),
                explanation=(
                    f"{issue_text}. Bandit rule {test_id} with {raw_conf.lower()} confidence."
                ),
                suggestion=suggestion,
                contains_secret=test_id in {"B105", "B106", "B107"},
            )
        )
    return ToolResult(findings=findings, status="ok")


# ----------------------------------------------------------------- Gitleaks
def _ci_get(data: dict, *names: str) -> object:
    lowered = {str(k).lower(): v for k, v in data.items()}
    for name in names:
        if name.lower() in lowered:
            return lowered[name.lower()]
    return None


def _gitleaks_chunks(files: dict[str, str]) -> list[list[tuple[str, str]]]:
    """Split sandbox files into bounded (relative, absolute) chunks."""
    chunks: list[list[tuple[str, str]]] = []
    current: list[tuple[str, str]] = []
    current_bytes = 0
    for rel in sorted(files):
        path = files[rel]
        try:
            size = Path(path).stat().st_size
        except OSError:
            size = 0
        if current and (
            len(current) >= GITLEAKS_CHUNK_FILES
            or current_bytes + size > GITLEAKS_CHUNK_BYTES
        ):
            chunks.append(current)
            current = []
            current_bytes = 0
        current.append((rel, path))
        current_bytes += size
    if current:
        chunks.append(current)
    return chunks


def _run_gitleaks_chunk(
    binary: str, files: list[tuple[str, str]], settings: Settings
) -> tuple[list[Finding], str, str]:
    """Run Gitleaks on one file chunk and return (findings, status, note)."""
    chunk_root = tempfile.mkdtemp(prefix="mini-devin-gitleaks-chunk-")
    report_dir = tempfile.mkdtemp(prefix="mini-devin-gitleaks-report-")
    report_path = str(Path(report_dir) / "report.json")
    try:
        for rel, abs_path in files:
            target = Path(chunk_root) / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(abs_path, target)
        env = _tool_env(chunk_root)
        env["PATH"] = os.environ.get("PATH", "")
        env["HOME"] = os.environ.get("HOME", chunk_root)
        commands = [
            [
                binary, "detect", "--no-git", "--source", chunk_root,
                "--report-format", "json", "--report-path", report_path,
                "--exit-code", "0", "--redact",
            ],
            [
                binary, "dir", chunk_root, "--report-format", "json",
                "--report-path", report_path, "--exit-code", "0", "--redact",
            ],
        ]
        last_err = ""
        for cmd in commands:
            try:
                proc = subprocess.run(
                    cmd, capture_output=True, text=True,
                    timeout=settings.tool_timeout_seconds, env=env, check=False,
                )
            except subprocess.TimeoutExpired:
                return [], "timeout", "gitleaks timed out on a file chunk."
            except OSError:
                return [], "error", "gitleaks could not be started."
            if Path(report_path).exists():
                break
            last_err = redact_text((proc.stderr or proc.stdout or "").strip())
            if "unknown command" not in last_err.lower() and "incorrect usage" not in last_err.lower():
                break
        if not Path(report_path).exists():
            if last_err:
                return [], "error", f"gitleaks failed: {truncate(last_err, 200)}"
            return [], "ok", ""
        try:
            raw = Path(report_path).read_text(encoding="utf-8", errors="replace").strip() or "[]"
            data = json.loads(raw)
        except (OSError, json.JSONDecodeError):
            return [], "error", "gitleaks returned invalid JSON."
    finally:
        shutil.rmtree(report_dir, ignore_errors=True)
        shutil.rmtree(chunk_root, ignore_errors=True)

    findings: list[Finding] = []
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict):
            continue
        file_field = str(_ci_get(item, "File", "file", "path") or "")
        rel = _rel_from_sandbox(file_field, chunk_root)
        if not rel or not safe_rel_path(rel):
            continue
        try:
            line_no = int(_ci_get(item, "StartLine", "startLine", "start_line", "line") or 0)
        except (TypeError, ValueError):
            line_no = 0
        if line_no < 1:
            continue
        rule_id = str(_ci_get(item, "RuleID", "ruleID", "ruleId", "rule_id") or "secret")
        description = str(_ci_get(item, "Description", "description") or "Potential secret detected.")
        low_rule = rule_id.lower()
        severity = (
            Severity.critical
            if ("private-key" in low_rule or "aws" in low_rule or "rsa" in low_rule)
            else Severity.high
        )
        findings.append(
            Finding(
                title=f"Secret detected: {truncate(rule_id, 80)}",
                file_path=rel,
                line=line_no,
                severity=severity,
                category=Category.security,
                cwe="CWE-798",
                source=Source.gitleaks,
                sources=[Source.gitleaks.value],
                rule_id=f"gitleaks-{rule_id}",
                confidence=0.9,
                explanation=(
                    f"Gitleaks rule `{rule_id}` matched a value that looks like a secret: "
                    f"{truncate(description, 200)} The secret value is redacted."
                ),
                suggestion=(
                    "Remove the secret from the repository, rotate it, and load it from "
                    "environment variables or a secret manager."
                ),
                contains_secret=True,
            )
        )
    return findings, "ok", ""


def run_gitleaks(
    new_files: dict[str, str], sandbox_root: str, settings: Settings
) -> ToolResult:
    binary = find_tool("gitleaks", settings.gitleaks_bin)
    if not binary:
        return ToolResult(
            status="not_installed",
            note="gitleaks is not installed; skipped (built-in secret rules still ran).",
        )
    if not new_files:
        return ToolResult(status="skipped")
    chunks = _gitleaks_chunks(new_files)
    findings: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()
    failed: list[tuple[str, str]] = []
    for chunk in chunks:
        chunk_findings, status, note = _run_gitleaks_chunk(binary, chunk, settings)
        if status != "ok":
            failed.append((status, note))
            continue
        for finding in chunk_findings:
            key = (finding.file_path, finding.line, finding.rule_id or "")
            if key not in seen:
                seen.add(key)
                findings.append(finding)
    if failed:
        status = "timeout" if all(s == "timeout" for s, _ in failed) else "error"
        reason = failed[0][1] or "gitleaks chunk failed"
        note = (
            f"gitleaks skipped {len(failed)} of {len(chunks)} file chunk(s): "
            f"{truncate(reason, 160)}"
        )
        return ToolResult(findings=findings, status=status, note=note)
    return ToolResult(findings=findings, status="ok")


# ------------------------------------------------------------------ runner
def run_external_tools(
    diffs: list[FileDiff], context: dict[str, str], settings: Settings
) -> tuple[list[Finding], dict[str, str], list[str]]:
    """Run Ruff, Bandit and Gitleaks on sandboxed copies of changed files."""
    statuses = {"ruff": "skipped", "bandit": "skipped", "gitleaks": "skipped"}
    warnings: list[str] = []
    wanted = {
        d.path: context[d.path]
        for d in diffs
        if d.status != "removed"
        and not d.is_binary
        and d.path in context
        and safe_rel_path(d.path)
        and context[d.path]
    }
    if not wanted:
        return [], statuses, warnings
    added = {
        (d.path, line.new_line)
        for d in diffs
        for hunk in d.hunks
        for line in hunk.lines
        if line.kind == "add" and line.new_line is not None
    }
    findings: list[Finding] = []
    with tempfile.TemporaryDirectory(prefix="mini-devin-sandbox-") as sandbox:
        new_files, _ = _write_sandbox(sandbox, wanted)
        if not new_files:
            return [], statuses, warnings
        for name, runner in (
            ("ruff", run_ruff),
            ("bandit", run_bandit),
            ("gitleaks", run_gitleaks),
        ):
            result = runner(new_files, sandbox, settings)
            statuses[name] = result.status
            findings.extend(result.findings)
            if result.note:
                warnings.append(result.note)
    # Tools scan whole files; keep only findings on lines added by the PR.
    findings = [f for f in findings if (f.file_path, f.line) in added]
    return findings, statuses, warnings
