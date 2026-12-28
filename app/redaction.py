"""Secret detection helpers and redaction.

These helpers are used to (a) redact secrets from reports and from content sent
to LLM providers, and (b) support the built-in deterministic secret rules.
"""

from __future__ import annotations

import re

# Identifier (or identifier suffix) that names a credential, e.g. API_KEY,
# DB_PASSWORD, my_secret_key, or the bare word password.
_CREDENTIAL_NAME = (
    r"(?:[A-Za-z_][A-Za-z0-9_]*?)?(?:"
    r"private[_-]?key|client[_-]?secret|access[_-]?key|auth[_-]?token|secret[_-]?key|"
    r"api[_-]?key|apikey|password|passwd|pwd|secret|token"
    r")\b"
)

# Credential assignment, e.g.  API_KEY = "abcd1234"  or  password: str = "hunter2"
CREDENTIAL_ASSIGNMENT_RE = re.compile(
    r"(?i)\b" + _CREDENTIAL_NAME + r"\s*"
    r"(?::\s*[A-Za-z_][\w\[\]| ]*=\s*|=(?!=)\s*|:\s*)"
    r"(['\"])([^'\"\n]{6,})\1"
)

PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?"
    r"(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|$)"
)

TOKEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
]

PLACEHOLDER_VALUES = {
    "password",
    "passwd",
    "secret",
    "changeme",
    "change_me",
    "change-me",
    "example",
    "example123",
    "your_password",
    "your-password",
    "your_api_key",
    "your-api-key",
    "api_key",
    "token",
    "test",
    "testing",
    "dummy",
    "replace_me",
    "replace-me",
    "insert_here",
    "your_token_here",
    "none",
    "null",
    "xxx",
    "xxxx",
    "xxxxx",
    "********",
}


def is_placeholder_secret(value: str) -> bool:
    """Return True when a credential-like value looks like a placeholder."""
    v = (value or "").strip()
    if len(v) < 6:
        return True
    low = v.lower()
    if low in PLACEHOLDER_VALUES:
        return True
    if low.startswith(("<", "${", "{{", "%(")):
        return True
    if len(set(low)) <= 2:
        return True
    return False


def has_secret(text: str) -> bool:
    """Return True when text contains a recognised secret pattern."""
    if not text:
        return False
    if PRIVATE_KEY_RE.search(text):
        return True
    for _, pattern in TOKEN_PATTERNS:
        if pattern.search(text):
            return True
    for match in CREDENTIAL_ASSIGNMENT_RE.finditer(text):
        if not is_placeholder_secret(match.group(2)):
            return True
    return False


def _redact_assignment(match: re.Match[str]) -> str:
    value = match.group(2)
    if is_placeholder_secret(value):
        return match.group(0)
    return match.group(0).replace(value, "[REDACTED]", 1)


def redact_text(text: str) -> str:
    """Replace recognised secret values in text with [REDACTED]."""
    if not text:
        return text
    out = PRIVATE_KEY_RE.sub("[REDACTED PRIVATE KEY]", text)
    for _, pattern in TOKEN_PATTERNS:
        out = pattern.sub("[REDACTED]", out)
    out = CREDENTIAL_ASSIGNMENT_RE.sub(_redact_assignment, out)
    return out


def extract_secret_values(text: str) -> list[str]:
    """Return the raw secret values found in a line of text (longest first)."""
    if not text:
        return []
    values: list[str] = []
    for match in PRIVATE_KEY_RE.finditer(text):
        values.append(match.group(0))
    for _, pattern in TOKEN_PATTERNS:
        for match in pattern.finditer(text):
            values.append(match.group(0))
    for match in CREDENTIAL_ASSIGNMENT_RE.finditer(text):
        value = match.group(2)
        if not is_placeholder_secret(value):
            values.append(value)
    unique = {v for v in values if len(v) >= 6}
    return sorted(unique, key=len, reverse=True)


def redact_values(text: str, values: list[str] | set[str]) -> str:
    """Replace specific secret values in text with [REDACTED]."""
    out = text or ""
    for value in sorted(set(values or []), key=len, reverse=True):
        if value and len(value) >= 6:
            out = out.replace(value, "[REDACTED]")
    return out
