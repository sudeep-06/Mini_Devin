"""Deterministic pattern rules applied to added diff lines.

These rules work without any LLM, so the review pipeline still produces useful
results when no model is available.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from app.models import Category, FileDiff, Finding, Severity, Source
from app.redaction import CREDENTIAL_ASSIGNMENT_RE, is_placeholder_secret
from app.utils import CODE_LANGUAGES, JS_LANGUAGES, PYTHON_LANGUAGES, is_test_path

PY = PYTHON_LANGUAGES
JS = JS_LANGUAGES
SQL_VERB = r"\b(?:select|insert|update|delete)\b"


@dataclass(frozen=True)
class StaticRule:
    id: str
    title: str
    pattern: re.Pattern[str]
    severity: Severity
    category: Category
    cwe: str | None
    explanation: str
    suggestion: str
    languages: frozenset[str] | None = None
    secret: bool = False
    confidence: float = 0.7
    accept: Callable[[re.Match[str], str], bool] | None = None


def _credential_ok(match: re.Match[str], _line: str) -> bool:
    return not is_placeholder_secret(match.group(2))


def _innerhtml_ok(match: re.Match[str], line: str) -> bool:
    rhs = line[match.end():].strip()
    if re.match(r"^([\"'])(?:(?!\1).)*\1\s*;?\s*$", rhs):
        return False
    if rhs.startswith("`") and "${" not in rhs:
        return False
    return True


def _sql_py_pattern() -> re.Pattern[str]:
    return re.compile(
        r"(?i)\b(?:execute|executemany|raw|query)\s*\(\s*(?:"
        r"f(?:\"[^\"\n]*" + SQL_VERB + r"[^\"\n]*\{|'[^'\n]*" + SQL_VERB + r"[^'\n]*\{)"
        r"|(?:\"[^\"\n]*" + SQL_VERB + r"[^\"\n]*\"|'[^'\n]*" + SQL_VERB + r"[^'\n]*')"
        r"\s*(?:\.format\s*\(|\+|%)"
        r")"
    )


def _sql_js_pattern() -> re.Pattern[str]:
    return re.compile(
        r"(?i)\b(?:query|execute)\s*\(\s*`[^`\n]*" + SQL_VERB + r"[^`\n]*\$\{"
        r'|(?:query|execute)\s*\(\s*["\'][^"\'\n]*' + SQL_VERB
        + r'[^"\'\n]*["\']\s*\+\s*[A-Za-z_$]'
    )


def _js_exec_ok(match: re.Match[str], line: str) -> bool:
    window = line[match.start(): match.start() + 200]
    if "${" in window:
        return True
    rhs = line[match.end(): match.end() + 150]
    return bool(re.search(r"(?:[A-Za-z_$][\w$.]*\s*\+|\+\s*[A-Za-z_$])", rhs))


RULES: list[StaticRule] = [
    # ----- secrets -----------------------------------------------------------
    StaticRule(
        id="private-key",
        title="Private key committed in code",
        pattern=re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
        severity=Severity.critical,
        category=Category.security,
        cwe="CWE-798",
        explanation="A private key block was added to the repository. Anyone with read access can use it.",
        suggestion="Remove the key, rotate it immediately, and store secrets in a secret manager or environment variable.",
        secret=True,
        confidence=0.95,
    ),
    StaticRule(
        id="aws-access-key",
        title="AWS access key ID detected",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        severity=Severity.critical,
        category=Category.security,
        cwe="CWE-798",
        explanation="An AWS access key ID is hardcoded. Combined with a secret key it gives access to AWS resources.",
        suggestion="Remove and rotate the key. Load credentials from environment variables or IAM roles.",
        secret=True,
        confidence=0.95,
    ),
    StaticRule(
        id="github-token",
        title="GitHub token detected",
        pattern=re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
        severity=Severity.critical,
        category=Category.security,
        cwe="CWE-798",
        explanation="A GitHub access token was committed. It can be used to read or modify repositories.",
        suggestion="Revoke the token, create a new one, and pass it through an environment variable or secret store.",
        secret=True,
        confidence=0.95,
    ),
    StaticRule(
        id="slack-token",
        title="Slack token detected",
        pattern=re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
        severity=Severity.high,
        category=Category.security,
        cwe="CWE-798",
        explanation="A Slack API token was committed to source control.",
        suggestion="Revoke the token and load it from an environment variable or secret manager.",
        secret=True,
        confidence=0.9,
    ),
    StaticRule(
        id="hardcoded-credential",
        title="Hardcoded credential",
        pattern=CREDENTIAL_ASSIGNMENT_RE,
        severity=Severity.high,
        category=Category.security,
        cwe="CWE-798",
        explanation="A credential is written directly in source code. Secrets in source control are hard to rotate and easy to leak.",
        suggestion="Remove the value, rotate it, and read it at runtime from environment variables or a secret manager.",
        secret=True,
        confidence=0.8,
        accept=_credential_ok,
    ),
    # ----- injection ---------------------------------------------------------
    StaticRule(
        id="sql-injection",
        title="Possible SQL injection",
        pattern=_sql_py_pattern(),
        severity=Severity.high,
        category=Category.security,
        cwe="CWE-89",
        explanation="The SQL query is built with an f-string, format(), or concatenation. Untrusted input can change the query.",
        suggestion="Use a parameterized query with placeholders, for example `cursor.execute(sql, (user_id,))`.",
        languages=PY,
        confidence=0.8,
    ),
    StaticRule(
        id="sql-injection-js",
        title="Possible SQL injection",
        pattern=_sql_js_pattern(),
        severity=Severity.high,
        category=Category.security,
        cwe="CWE-89",
        explanation="The SQL query is built with a template literal or string concatenation. Untrusted input can change the query.",
        suggestion="Use parameterized queries or a query builder that escapes values.",
        languages=JS,
        confidence=0.8,
    ),
    StaticRule(
        id="code-injection-python",
        title="Dangerous use of eval/exec",
        pattern=re.compile(r"(?<![\w.])(?:eval|exec)\s*\("),
        severity=Severity.high,
        category=Category.security,
        cwe="CWE-95",
        explanation="eval() and exec() run arbitrary Python code from strings. Untrusted input leads to remote code execution.",
        suggestion="Avoid dynamic execution. Use ast.literal_eval for literals or explicit parsing.",
        languages=PY,
        confidence=0.85,
    ),
    StaticRule(
        id="code-injection-js",
        title="Dangerous dynamic code execution",
        pattern=re.compile(r"(?<![\w.$])eval\s*\(|\bnew\s+Function\s*\("),
        severity=Severity.high,
        category=Category.security,
        cwe="CWE-95",
        explanation="eval() and new Function() run arbitrary JavaScript from strings. Untrusted input leads to cross-site scripting or code execution.",
        suggestion="Use JSON.parse for data and explicit functions for logic.",
        languages=JS,
        confidence=0.85,
    ),
    StaticRule(
        id="command-injection-js",
        title="Possible OS command injection",
        pattern=re.compile(
            r"\b(?:exec|execSync)\s*\((?=[^)\n]*(?:\$\{|[A-Za-z_$][\w$.]*\s*\+|\+\s*[A-Za-z_$]))"
        ),
        severity=Severity.high,
        category=Category.security,
        cwe="CWE-78",
        explanation="A shell command is built from a template string or concatenated values. Untrusted input can run extra commands.",
        suggestion="Use execFile/spawn with an argument array, and validate user input.",
        languages=JS,
        confidence=0.8,
        accept=_js_exec_ok,
    ),
    StaticRule(
        id="os-system",
        title="Shell command execution with os.system",
        pattern=re.compile(r"\bos\.system\s*\("),
        severity=Severity.high,
        category=Category.security,
        cwe="CWE-78",
        explanation="os.system passes a string to the system shell, which allows command injection.",
        suggestion="Use subprocess.run([...], shell=False) with an argument list.",
        languages=PY,
        confidence=0.85,
    ),
    StaticRule(
        id="subprocess-shell-true",
        title="Subprocess call with shell=True",
        pattern=re.compile(r"\bshell\s*=\s*True\b"),
        severity=Severity.high,
        category=Category.security,
        cwe="CWE-78",
        explanation="shell=True lets shell metacharacters in arguments start extra commands.",
        suggestion="Pass an argument list and keep shell=False.",
        languages=PY,
        confidence=0.85,
    ),
    StaticRule(
        id="xss-innerhtml",
        title="Unsafe DOM write with innerHTML",
        pattern=re.compile(r"\.innerHTML\s*\+?=\s*"),
        severity=Severity.medium,
        category=Category.security,
        cwe="CWE-79",
        explanation="Assigning dynamic values to innerHTML can inject scripts when the value contains untrusted input.",
        suggestion="Use textContent, or sanitize the HTML with a trusted library before inserting it.",
        languages=JS,
        confidence=0.7,
        accept=_innerhtml_ok,
    ),
    StaticRule(
        id="xss-dangerously-set-html",
        title="Unsafe HTML injection with dangerouslySetInnerHTML",
        pattern=re.compile(r"\bdangerouslySetInnerHTML\b"),
        severity=Severity.medium,
        category=Category.security,
        cwe="CWE-79",
        explanation="dangerouslySetInnerHTML inserts raw HTML. Untrusted content can run scripts in the page.",
        suggestion="Render text as normal React children, or sanitize the HTML with DOMPurify first.",
        languages=JS,
        confidence=0.75,
    ),
    StaticRule(
        id="xss-document-write",
        title="Unsafe HTML injection with document.write",
        pattern=re.compile(r"\bdocument\.write(?:ln)?\s*\("),
        severity=Severity.medium,
        category=Category.security,
        cwe="CWE-79",
        explanation="document.write writes raw HTML into the page and enables cross-site scripting.",
        suggestion="Create DOM nodes and set textContent, or sanitize the input.",
        languages=JS,
        confidence=0.7,
    ),
    # ----- unsafe deserialization / TLS / crypto -----------------------------
    StaticRule(
        id="unsafe-deserialization",
        title="Unsafe deserialization",
        pattern=re.compile(r"\b(?:pickle|_pickle|dill|marshal|cPickle)\.loads?\s*\("),
        severity=Severity.high,
        category=Category.security,
        cwe="CWE-502",
        explanation="Loading pickle, dill, or marshal data can execute arbitrary code when the input is attacker-controlled.",
        suggestion="Use JSON for data exchange, or verify a signature before loading.",
        languages=PY,
        confidence=0.85,
    ),
    StaticRule(
        id="yaml-unsafe-load",
        title="Unsafe YAML load",
        pattern=re.compile(r"\byaml\.load\s*\((?![^)\n]*(?:SafeLoader|CSafeLoader|BaseLoader))"),
        severity=Severity.high,
        category=Category.security,
        cwe="CWE-502",
        explanation="yaml.load without a safe loader can create arbitrary Python objects.",
        suggestion="Use yaml.safe_load(data) or pass Loader=yaml.SafeLoader.",
        languages=PY,
        confidence=0.8,
    ),
    StaticRule(
        id="tls-verify-disabled",
        title="TLS certificate verification disabled",
        pattern=re.compile(
            r"\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false\b|"
            r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0\b|"
            r"ssl\._create_unverified_context\s*\("
        ),
        severity=Severity.medium,
        category=Category.security,
        cwe="CWE-295",
        explanation="Certificate verification is turned off, so an attacker on the network can read or change traffic.",
        suggestion="Enable certificate verification and point the client to a proper CA bundle if needed.",
        confidence=0.85,
    ),
    StaticRule(
        id="weak-hash",
        title="Weak hash algorithm (MD5/SHA-1)",
        pattern=re.compile(r"\bhashlib\.(?:md5|sha1)\s*\(|\bMessageDigest\.getInstance\s*\(\s*[\"'](?:MD5|SHA-?1)[\"']"),
        severity=Severity.medium,
        category=Category.security,
        cwe="CWE-328",
        explanation="MD5 and SHA-1 are broken for security uses such as passwords or signatures.",
        suggestion="Use SHA-256 or better for integrity, and a password hash such as scrypt, bcrypt, or argon2 for passwords.",
        confidence=0.8,
    ),
    StaticRule(
        id="insecure-tempfile",
        title="Insecure temporary file with tempfile.mktemp",
        pattern=re.compile(r"\btempfile\.mktemp\s*\("),
        severity=Severity.medium,
        category=Category.security,
        cwe="CWE-377",
        explanation="tempfile.mktemp is deprecated because the file name can be guessed and taken by an attacker first.",
        suggestion="Use tempfile.NamedTemporaryFile or tempfile.TemporaryDirectory.",
        languages=PY,
        confidence=0.8,
    ),
    StaticRule(
        id="weak-random-secret",
        title="Non-cryptographic random used for a secret",
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|token|secret|otp|nonce|reset[_-]?code|api[_-]?key)\w*"
            r"\s*=\s*[^\n]*\brandom\.(?:random|randint|choice|choices|randrange|sample)\s*\("
        ),
        severity=Severity.medium,
        category=Category.security,
        cwe="CWE-338",
        explanation="Python's random module is predictable and must not generate tokens, passwords, or OTPs.",
        suggestion="Use the secrets module, for example secrets.token_urlsafe(32).",
        languages=PY,
        confidence=0.75,
    ),
    StaticRule(
        id="chmod-world-writable",
        title="World-writable permissions",
        pattern=re.compile(r"\bchmod\s*\(\s*[^,]+,\s*0o?777\b|\bchmod\s+777\b"),
        severity=Severity.medium,
        category=Category.security,
        cwe="CWE-732",
        explanation="Permissions 777 let any local user modify or execute the file.",
        suggestion="Grant only the permissions the owner needs, for example 0o600 for data files or 0o755 for executables.",
        confidence=0.8,
    ),
    # ----- framework / debug / auth -----------------------------------------
    StaticRule(
        id="flask-debug",
        title="Debug mode enabled",
        pattern=re.compile(r"\.run\s*\([^)\n]*debug\s*=\s*True"),
        severity=Severity.medium,
        category=Category.security,
        cwe="CWE-489",
        explanation="Debug mode exposes an interactive debugger that can run code if an error page is reachable.",
        suggestion="Disable debug mode in production; control it with an environment variable for local development.",
        languages=PY,
        confidence=0.8,
    ),
    StaticRule(
        id="csrf-exempt",
        title="CSRF protection disabled",
        pattern=re.compile(r"@csrf_exempt\b"),
        severity=Severity.medium,
        category=Category.security,
        cwe="CWE-352",
        explanation="@csrf_exempt turns off cross-site request forgery protection for this view.",
        suggestion="Keep CSRF protection on, or require a valid token for state-changing requests.",
        languages=PY,
        confidence=0.75,
    ),
]


# Languages where non-secret, language-agnostic rules are meaningful.
_CODEISH_LANGUAGES = CODE_LANGUAGES | {
    "go", "java", "ruby", "rust", "c", "cpp", "csharp", "php", "kotlin", "swift",
    "bash", "other",
}


def _docstring_lines(context: dict[str, str] | None) -> dict[str, set[int]]:
    """Return line numbers of module, class and function docstrings per Python file."""
    import ast

    result: dict[str, set[int]] = {}
    for path, text in (context or {}).items():
        if not path.endswith((".py", ".pyi")) or not text:
            continue
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        lines: set[int] = set()
        for node in ast.walk(tree):
            if not isinstance(
                node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
            ):
                continue
            body = getattr(node, "body", None) or []
            if not body:
                continue
            first = body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                end = getattr(first, "end_lineno", first.lineno) or first.lineno
                lines.update(range(first.lineno, end + 1))
        result[path] = lines
    return result


def scan_static_rules(
    diffs: list[FileDiff], context: dict[str, str] | None = None
) -> list[Finding]:
    """Scan added lines of each diff for deterministic rule matches."""
    findings: list[Finding] = []
    seen: set[tuple[str, str, int]] = set()
    doc_lines = _docstring_lines(context)
    for diff in diffs:
        if diff.status == "removed" or diff.is_binary:
            continue
        test_file = is_test_path(diff.path)
        for hunk in diff.hunks:
            for line in hunk.lines:
                if line.kind != "add" or line.new_line is None:
                    continue
                content = line.content
                stripped = content.strip()
                if not stripped:
                    continue
                is_comment = stripped.startswith(("#", "//", "/*", "*"))
                is_docstring = line.new_line in doc_lines.get(diff.path, ())
                for rule in RULES:
                    if not rule.secret and (is_comment or is_docstring):
                        # Prose in comments and docstrings is not executable code.
                        continue
                    if test_file and rule.id in {"unsafe-deserialization", "yaml-unsafe-load"}:
                        # Tests round-trip pickle/YAML fixtures on purpose.
                        continue
                    if rule.languages is not None:
                        if diff.language not in rule.languages:
                            continue
                    elif not rule.secret:
                        # Secrets may appear in any text file; other generic rules
                        # only run on source code.
                        if diff.language not in _CODEISH_LANGUAGES:
                            continue
                    match = rule.pattern.search(content)
                    if not match:
                        continue
                    if rule.accept and not rule.accept(match, content):
                        continue
                    key = (rule.id, diff.path, line.new_line)
                    if key in seen:
                        continue
                    seen.add(key)
                    title = rule.title
                    findings.append(
                        Finding(
                            title=title,
                            file_path=diff.path,
                            line=line.new_line,
                            severity=rule.severity,
                            category=rule.category,
                            cwe=rule.cwe,
                            source=Source.static_rule,
                            sources=[Source.static_rule.value],
                            rule_id=rule.id,
                            confidence=rule.confidence,
                            explanation=rule.explanation,
                            suggestion=rule.suggestion,
                            contains_secret=rule.secret,
                        )
                    )
    return findings
