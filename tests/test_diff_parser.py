"""Tests for unified diff parsing and the diff index."""

from __future__ import annotations

from app.diff_parser import DiffIndex, build_file_diff, parse_patch


def test_parse_patch_line_numbers_and_kinds():
    patch = (
        "@@ -10,4 +10,5 @@ def f():\n"
        " context1\n"
        "-old line\n"
        "+new line 1\n"
        "+new line 2\n"
        " context2\n"
        "\\ No newline at end of file\n"
    )
    hunks = parse_patch(patch)
    assert len(hunks) == 1
    hunk = hunks[0]
    assert (hunk.old_start, hunk.old_lines, hunk.new_start, hunk.new_lines) == (10, 4, 10, 5)
    assert hunk.section == "def f():"
    got = [(ln.kind, ln.old_line, ln.new_line, ln.content) for ln in hunk.lines]
    assert got == [
        ("context", 10, 10, "context1"),
        ("del", 11, None, "old line"),
        ("add", None, 11, "new line 1"),
        ("add", None, 12, "new line 2"),
        ("context", 12, 13, "context2"),
    ]


def test_parse_patch_multiple_hunks_and_blank_lines():
    patch = (
        "@@ -1,2 +1,2 @@\n"
        "-a\n"
        "+b\n"
        " c\n"
        "@@ -20,1 +20,2 @@\n"
        " keep\n"
        "+added\n"
    )
    hunks = parse_patch(patch)
    assert len(hunks) == 2
    assert hunks[1].lines[1].new_line == 21
    assert parse_patch(None) == []
    assert parse_patch("") == []


def test_build_file_diff_and_index():
    entry = {
        "filename": "src/app.py",
        "status": "modified",
        "additions": 1,
        "deletions": 1,
        "patch": "@@ -1,2 +1,2 @@\n-old\n+new\n context\n",
    }
    fd = build_file_diff(entry)
    assert fd.path == "src/app.py"
    assert fd.language == "python"
    assert not fd.is_test
    index = DiffIndex([fd])
    assert index.is_diff_line("src/app.py", 1)
    assert index.is_diff_line("src/app.py", 2)
    assert not index.is_diff_line("src/app.py", 3)
    assert index.added_lines("src/app.py") == {1: "new"}
    assert index.new_lines("src/app.py") == {1: "new", 2: "context"}
    assert index.resolve_path("./src/app.py") == "src/app.py"
    assert index.resolve_path("/sandbox/src/app.py") == "src/app.py"
    assert index.resolve_path("other/file.py") is None
    assert index.resolve_path("../src/app.py") is None


def test_diff_index_resolves_unique_basename_only():
    diffs = [
        build_file_diff({"filename": "a/util.py", "patch": "@@ -1,1 +1,1 @@\n+x\n"}),
        build_file_diff({"filename": "b/other.py", "patch": "@@ -1,1 +1,1 @@\n+y\n"}),
    ]
    index = DiffIndex(diffs)
    assert index.resolve_path("util.py") == "a/util.py"
    assert index.resolve_path("other.py") == "b/other.py"

    diffs_ambiguous = [
        build_file_diff({"filename": "a/util.py", "patch": "@@ -1,1 +1,1 @@\n+x\n"}),
        build_file_diff({"filename": "b/util.py", "patch": "@@ -1,1 +1,1 @@\n+y\n"}),
    ]
    ambiguous = DiffIndex(diffs_ambiguous)
    assert ambiguous.resolve_path("util.py") is None
    assert ambiguous.resolve_path("a/util.py") == "a/util.py"


def test_build_file_diff_truncates_large_patch_and_detects_binary():
    big = "@@ -1,1 +1,1 @@\n+" + "x" * 500 + "\n"
    fd = build_file_diff({"filename": "app/big.py", "patch": big}, max_patch_chars=100)
    assert fd.truncated
    assert len(fd.patch) == 100

    image = build_file_diff({"filename": "assets/logo.png", "status": "added"})
    assert image.is_binary
    test_file = build_file_diff({"filename": "tests/test_x.py", "patch": "@@ -1,1 +1,1 @@\n+x\n"})
    assert test_file.is_test
