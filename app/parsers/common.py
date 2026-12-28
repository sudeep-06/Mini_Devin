"""Shared parser data structures and helpers."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field


@dataclass
class CodeUnit:
    name: str
    kind: str  # "function" | "method" | "class"
    start_line: int
    end_line: int
    parent: str | None = None
    complexity: int = 0
    params: list[str] = field(default_factory=list)
    body_hash: str = ""
    statement_count: int = 0

    def intersects(self, lines: dict[int, str] | set[int]) -> bool:
        keys = lines.keys() if isinstance(lines, dict) else lines
        return any(self.start_line <= ln <= self.end_line for ln in keys)

    def first_line_in(self, lines: dict[int, str] | set[int]) -> int | None:
        keys = lines.keys() if isinstance(lines, dict) else lines
        hits = sorted(ln for ln in keys if self.start_line <= ln <= self.end_line)
        return hits[0] if hits else None

    def preferred_line(self, lines: dict[int, str] | set[int]) -> int | None:
        keys = lines.keys() if isinstance(lines, dict) else lines
        if self.start_line in keys:
            return self.start_line
        return self.first_line_in(keys)


_LINE_COMMENT_RE = re.compile(r"(?:#|//).*$")
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)


def fill_text_body_hashes(units: list[CodeUnit], content: str) -> list[CodeUnit]:
    """Fill body_hash/statement_count from source text (used for JS/TS units)."""
    lines = content.splitlines()
    for unit in units:
        if unit.body_hash:
            continue
        # Skip the declaration/signature line so two functions with the same body
        # but different names hash the same.
        if unit.end_line > unit.start_line:
            start = max(unit.start_line, 0)
        else:
            start = max(unit.start_line - 1, 0)
        end = min(unit.end_line, len(lines))
        chunk = "\n".join(lines[start:end])
        chunk = _BLOCK_COMMENT_RE.sub("", chunk)
        normalized_lines = []
        for line in chunk.splitlines():
            cleaned = _LINE_COMMENT_RE.sub("", line).strip()
            cleaned = re.sub(r"\s+", " ", cleaned)
            if cleaned and cleaned not in {"{", "}", "};", "});"}:
                normalized_lines.append(cleaned)
        compact = "\n".join(normalized_lines)
        unit.statement_count = len(normalized_lines)
        if len(compact) >= 40:
            unit.body_hash = hashlib.sha256(compact.encode("utf-8")).hexdigest()[:16]
    return units
