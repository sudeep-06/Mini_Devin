"""CODEOWNERS parsing and path matching.

Supports the GitHub CODEOWNERS rules that matter for review routing:
comments, last-match-wins, anchored patterns (leading or inner slash),
directory patterns (trailing slash) and ``*``, ``**`` and ``?`` wildcards.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

CODEOWNERS_LOCATIONS: tuple[str, ...] = (
    ".github/CODEOWNERS",
    "CODEOWNERS",
    "docs/CODEOWNERS",
)


@dataclass(frozen=True)
class CodeownerRule:
    pattern: str
    owners: tuple[str, ...]
    regex: re.Pattern[str]


def _pattern_to_regex(pattern: str) -> re.Pattern[str]:
    pat = pattern.strip()
    directory_only = pat.endswith("/")
    if directory_only:
        pat = pat.rstrip("/") + "/**"
    anchored = pat.startswith("/") or "/" in pat
    pat = pat.lstrip("/")

    out: list[str] = []
    i = 0
    while i < len(pat):
        ch = pat[i]
        if ch == "*":
            if i + 1 < len(pat) and pat[i + 1] == "*":
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(ch))
        i += 1
    body = "".join(out)
    prefix = "^" if anchored else "^(?:.*/)?"
    return re.compile(prefix + body + "$")


def parse_codeowners(text: str) -> list[CodeownerRule]:
    """Parse CODEOWNERS text into ordered rules (later rules override earlier ones)."""
    rules: list[CodeownerRule] = []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        pattern = parts[0]
        owners = tuple(owner for owner in parts[1:] if owner)
        try:
            regex = _pattern_to_regex(pattern)
        except re.error:
            continue
        rules.append(CodeownerRule(pattern=pattern, owners=owners, regex=regex))
    return rules


def owners_for_path(rules: list[CodeownerRule], path: str) -> list[str]:
    """Return the owners from the last matching rule, or an empty list."""
    clean = (path or "").replace("\\", "/").lstrip("./")
    if not clean:
        return []
    matched: tuple[str, ...] = ()
    for rule in rules:
        if rule.regex.match(clean):
            matched = rule.owners
    return list(matched)
