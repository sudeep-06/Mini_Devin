"""Unified diff parsing and diff indexing."""

from __future__ import annotations

import re
from typing import Any

from app.models import FileDiff, Hunk, HunkLine
from app.utils import (
    is_binary_path,
    is_test_path,
    language_for_path,
    normalize_rel_path,
    safe_rel_path,
)

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")


def parse_patch(patch: str | None) -> list[Hunk]:
    """Parse a GitHub unified diff patch into hunks with line numbers."""
    if not patch:
        return []
    hunks: list[Hunk] = []
    current: Hunk | None = None
    old_no = 0
    new_no = 0
    for raw in patch.splitlines():
        match = HUNK_RE.match(raw)
        if match:
            old_start = int(match.group(1))
            old_lines = int(match.group(2)) if match.group(2) is not None else 1
            new_start = int(match.group(3))
            new_lines = int(match.group(4)) if match.group(4) is not None else 1
            current = Hunk(
                old_start=old_start,
                old_lines=old_lines,
                new_start=new_start,
                new_lines=new_lines,
                section=(match.group(5) or "").strip(),
            )
            hunks.append(current)
            old_no, new_no = old_start, new_start
            continue
        if current is None:
            continue
        if raw.startswith("\\"):
            continue
        if raw == "":
            continue
        if raw.startswith("+"):
            current.lines.append(HunkLine(kind="add", new_line=new_no, content=raw[1:]))
            new_no += 1
        elif raw.startswith("-"):
            current.lines.append(HunkLine(kind="del", old_line=old_no, content=raw[1:]))
            old_no += 1
        elif raw.startswith(" "):
            current.lines.append(
                HunkLine(kind="context", old_line=old_no, new_line=new_no, content=raw[1:])
            )
            old_no += 1
            new_no += 1
        else:
            # Non-hunk metadata (for example "diff --git ..."): stop this hunk.
            current = None
    return hunks


def build_file_diff(entry: dict[str, Any], max_patch_chars: int = 30_000) -> FileDiff:
    """Build a FileDiff from one entry of GitHub's "list pull request files" API."""
    path = normalize_rel_path(str(entry.get("filename") or ""))
    old_path_raw = entry.get("previous_filename")
    old_path = normalize_rel_path(str(old_path_raw)) if old_path_raw else None
    status = str(entry.get("status") or "modified")
    raw_patch = entry.get("patch") or ""
    if not isinstance(raw_patch, str):
        raw_patch = ""
    truncated = False
    if len(raw_patch) > max_patch_chars:
        raw_patch = raw_patch[:max_patch_chars]
        truncated = True
    return FileDiff(
        path=path,
        old_path=old_path,
        status=status,
        additions=int(entry.get("additions") or 0),
        deletions=int(entry.get("deletions") or 0),
        patch=raw_patch,
        hunks=parse_patch(raw_patch),
        language=language_for_path(path),
        is_binary=is_binary_path(path),
        is_test=is_test_path(path),
        truncated=truncated,
    )


class DiffIndex:
    """Lookup structure for file paths and line numbers present in the diff."""

    def __init__(self, diffs: list[FileDiff]):
        self.files: dict[str, FileDiff] = {}
        self._new: dict[str, dict[int, str]] = {}
        self._added: dict[str, dict[int, str]] = {}
        for diff in diffs:
            if not safe_rel_path(diff.path):
                continue
            self.files[diff.path] = diff
            new_map: dict[int, str] = {}
            add_map: dict[int, str] = {}
            for hunk in diff.hunks:
                for line in hunk.lines:
                    if line.new_line is not None:
                        new_map[line.new_line] = line.content
                        if line.kind == "add":
                            add_map[line.new_line] = line.content
            self._new[diff.path] = new_map
            self._added[diff.path] = add_map

    def has_file(self, path: str) -> bool:
        return path in self.files

    def new_lines(self, path: str) -> dict[int, str]:
        return self._new.get(path, {})

    def added_lines(self, path: str) -> dict[int, str]:
        return self._added.get(path, {})

    def is_diff_line(self, path: str, line: int) -> bool:
        return line in self._new.get(path, {})

    def content(self, path: str, line: int) -> str:
        return self._new.get(path, {}).get(line, "")

    def resolve_path(self, raw_path: str) -> str | None:
        """Resolve a reported path to a changed file in the diff.

        Accepts exact paths (with optional "./" prefix). As a fallback, a
        unique basename match is accepted; ambiguous basenames are rejected.
        """
        path = normalize_rel_path(raw_path)
        if ".." in path.split("/"):
            return None
        if path in self.files:
            return path
        # Some tools report absolute sandbox paths: accept an unambiguous suffix.
        for candidate in self.files:
            if path.endswith("/" + candidate):
                return candidate
        base = path.rsplit("/", 1)[-1]
        matches = [c for c in self.files if c.rsplit("/", 1)[-1] == base]
        if len(matches) == 1 and base:
            return matches[0]
        return None
