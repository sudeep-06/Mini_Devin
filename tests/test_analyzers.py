"""Tests for static rules, Python AST analysis, Tree-sitter parsing and heuristics."""

from __future__ import annotations

import pytest

from app.analyzers import tools as tools_module
from app.analyzers.heuristics import (
    scan_dependencies,
    scan_duplicate_code,
    scan_missing_tests,
)
from app.analyzers.static_rules import scan_static_rules
from app.analyzers.tools import run_external_tools
from app.diff_parser import DiffIndex, build_file_diff
from app.parsers.python_ast import analyze_python, parse_python_units
from app.parsers.treesitter import parse_js_units
from tests.conftest import APP_JS, NEW_USERS, OLD_USERS, added_file_patch, line_of, make_patch


def _add_fd(path: str, lines: list[str]):
    return build_file_diff(
        {"filename": path, "status": "added", "patch": added_file_patch(lines)}
    )


def _rule_ids(findings):
    return {f.rule_id for f in findings}


def test_static_rules_detect_security_patterns(sample_repo):
    users_fd = build_file_diff(sample_repo.files[0])
    js_fd = build_file_diff(sample_repo.files[1])
    findings = scan_static_rules([users_fd, js_fd])
    ids = _rule_ids(findings)

    assert "hardcoded-credential" in ids
    assert "sql-injection" in ids
    assert "code-injection-python" in ids
    assert "xss-innerhtml" in ids
    assert "sql-injection-js" in ids
    assert "code-injection-js" in ids

    secret = next(f for f in findings if f.rule_id == "hardcoded-credential")
    assert secret.line == sample_repo.lines["users_secret"]
    assert secret.severity.value == "high"
    assert secret.contains_secret
    assert secret.cwe == "CWE-798"

    sql = next(f for f in findings if f.rule_id == "sql-injection")
    assert sql.line == sample_repo.lines["users_sql"]
    assert sql.cwe == "CWE-89"

    xss = next(f for f in findings if f.rule_id == "xss-innerhtml")
    assert xss.line == sample_repo.lines["js_xss"]


def test_static_rules_ignore_placeholders_and_static_html():
    lines = [
        'password = "changeme"',
        'api_key = os.environ["API_KEY"]',
        'if password == "hunter2secret":',
        'el.innerHTML = "static markup";',
        'el.innerHTML = `<b>static</b>`;',
        'yaml.load(data, Loader=yaml.SafeLoader)',
    ]
    fd = _add_fd("web/app.js", lines)
    fd.language = "javascript"
    findings = scan_static_rules([fd])
    assert findings == []

    env = _add_fd("deploy.sh", ['  -e SONAR_TOKEN="$SONAR_TOKEN" \\', 'password = "$DB_PASSWORD"'])
    assert scan_static_rules([env]) == []


def test_static_rules_ignore_comments_and_docstrings():
    code = (
        '"""Remove unsafe subprocess shell=True calls from this module."""\n'
        "# os.system(user_input) is documented here only\n"
        "def run(cmd):\n"
        "    return subprocess.run(cmd, shell=True)\n"
    )
    fd = _add_fd("app/run.py", code.splitlines())
    findings = scan_static_rules([fd], {"app/run.py": code})
    lines = {f.line for f in findings if f.rule_id in {"os-system", "subprocess-shell-true"}}
    assert lines == {4}


def test_static_rules_command_injection_and_unsafe_yaml():
    fd_py = _add_fd(
        "app/run.py",
        [
            "os.system(user_cmd)",
            "subprocess.run(cmd, shell=True)",
            "data = yaml.load(raw)",
            "hashlib.md5(data).hexdigest()",
            "requests.get(url, verify=False)",
            "token = random.random()",
        ],
    )
    ids = _rule_ids(scan_static_rules([fd_py]))
    assert {"os-system", "subprocess-shell-true", "yaml-unsafe-load"} <= ids
    assert {"weak-hash", "tls-verify-disabled", "weak-random-secret"} <= ids

    fd_js = _add_fd(
        "web/run.js",
        [
            "const out = exec(`ls ${dir}`);",
            "const out2 = execSync('ls ' + dir);",
            'const safe = regex.exec("literal");',
            "new Function(userInput)();",
            "document.write(input);",
        ],
    )
    ids_js = _rule_ids(scan_static_rules([fd_js]))
    assert "command-injection-js" in ids_js
    assert "code-injection-js" in ids_js
    assert "xss-document-write" in ids_js


def test_python_ast_detects_changed_patterns(sample_repo):
    added = {i: line for i, line in enumerate(NEW_USERS.splitlines(), 1)}
    findings = analyze_python(NEW_USERS, "app/users.py", added)
    ids = _rule_ids(findings)

    assert "bare-except" in ids
    assert "mutable-default" in ids
    assert "code-injection" in ids
    assert "duplicate-code" in ids
    # Static regex rules also cover SQL injection; the AST catches calls with a query variable.
    bare = next(f for f in findings if f.rule_id == "bare-except")
    assert bare.line == sample_repo.lines["users_bare_except"]
    assert bare.cwe == "CWE-396"
    mutable = next(f for f in findings if f.rule_id == "mutable-default")
    assert mutable.line == sample_repo.lines["users_mutable_default"]
    dup = next(f for f in findings if f.rule_id == "duplicate-code")
    assert dup.line == sample_repo.lines["users_double_a"]
    assert dup.cwe == "CWE-1041"


def test_python_ast_only_reports_changed_lines(sample_repo):
    bare_line = sample_repo.lines["users_bare_except"]
    findings = analyze_python(NEW_USERS, "app/users.py", {bare_line: "    except:"})
    assert _rule_ids(findings) == {"bare-except"}


def test_python_ast_reports_syntax_error_on_added_line():
    code = "def broken(:\n    pass\n"
    findings = analyze_python(code, "app/bad.py", {1: "def broken(:", 2: "    pass"})
    assert len(findings) == 1
    assert findings[0].rule_id == "syntax-error"
    assert findings[0].severity.value == "high"


def test_python_ast_flags_close_cleanup_inside_is_closing_guard():
    code = (
        "class Stream:\n"
        "    async def aclose(self):\n"
        "        self._transport.close()\n"
        "        if not self._transport.is_closing():\n"
        "            self._transport.close()\n"
        "            try:\n"
        "                await sleep(0)\n"
        "            finally:\n"
        "                self._transport.abort()\n"
        "                await cancel_shielded_checkpoint()\n"
    )
    added = {i: line for i, line in enumerate(code.splitlines(), 1)}
    findings = analyze_python(code, "src/pkg/_asyncio.py", added)
    match = [f for f in findings if f.rule_id == "close-guard-skips-cleanup"]
    assert len(match) == 1
    assert match[0].line == 6
    assert match[0].category.value == "bug"


def test_python_ast_allows_close_cleanup_outside_guard():
    code = (
        "class Stream:\n"
        "    async def aclose(self):\n"
        "        self._transport.close()\n"
        "        try:\n"
        "            await sleep(0)\n"
        "        finally:\n"
        "            self._transport.abort()\n"
    )
    added = {i: line for i, line in enumerate(code.splitlines(), 1)}
    findings = analyze_python(code, "src/pkg/_asyncio.py", added)
    assert "close-guard-skips-cleanup" not in _rule_ids(findings)


def test_python_ast_flags_mutating_shared_attribute_alias():
    code = (
        "def routes(rules):\n"
        "    for rule in rules:\n"
        '        methods = rule.methods or set()\n'
        '        if getattr(rule, "provide_automatic_options", False):\n'
        '            methods.add("OPTIONS")\n'
    )
    added = {i: line for i, line in enumerate(code.splitlines(), 1)}
    findings = analyze_python(code, "src/pkg/cli.py", added)
    match = [f for f in findings if f.rule_id == "shared-container-mutation"]
    assert len(match) == 1
    assert match[0].line == 5
    assert match[0].category.value == "bug"
    # A fresh local set is not an attribute alias and must not be flagged.
    local = "def add_all(values):\n    seen = set()\n    seen.update(values)\n"
    local_added = {i: line for i, line in enumerate(local.splitlines(), 1)}
    assert "shared-container-mutation" not in _rule_ids(
        analyze_python(local, "src/pkg/util.py", local_added)
    )


def test_python_ast_sql_with_variable_run():
    code = "def q(cursor, name):\n    sql = f\"SELECT * FROM t WHERE n = '{name}'\"\n    cursor.execute(sql)\n"
    findings = analyze_python(code, "app/q.py", {1: "def q", 2: "sql", 3: "cursor.execute(sql)"})
    assert "sql-injection" in _rule_ids(findings)


def test_python_ast_skips_same_name_duplicate_methods():
    code = (
        "class A:\n"
        "    async def aclose(self):\n"
        "        self._closed = True\n"
        "        self._transport.close()\n"
        "        return None\n"
        "\n"
        "class B:\n"
        "    async def aclose(self):\n"
        "        self._closed = True\n"
        "        self._transport.close()\n"
        "        return None\n"
    )
    added = {i: line for i, line in enumerate(code.splitlines(), 1)}
    findings = analyze_python(code, "src/pkg/backend.py", added)
    assert "duplicate-code" not in _rule_ids(findings)


def test_tree_sitter_parses_js_units():
    units = parse_js_units(APP_JS, "javascript")
    names = {u.name for u in units}
    assert {"renderComment", "fetchUser", "runCode", "unusedHelper", "unusedHelperCopy"} <= names
    dup_units = [u for u in units if u.name == "unusedHelper"]
    assert dup_units and dup_units[0].body_hash
    assert dup_units[0].start_line == line_of(APP_JS, "export function unusedHelper(")


def test_duplicate_code_heuristic_for_js():
    fd = _add_fd("web/app.js", APP_JS.splitlines())
    units = {"web/app.js": parse_js_units(APP_JS, "javascript")}
    findings = scan_duplicate_code([fd], units)
    assert len(findings) == 1
    assert findings[0].rule_id == "duplicate-code"
    assert findings[0].line == line_of(APP_JS, "export function unusedHelper(")


def test_missing_test_heuristic_skips_prs_that_change_tests(sample_repo):
    diffs = [build_file_diff(entry) for entry in sample_repo.files]
    units = {
        "app/users.py": parse_python_units(NEW_USERS)[0],
        "web/app.js": parse_js_units(APP_JS, "javascript"),
    }
    context = sample_repo.contents
    findings, notes = scan_missing_tests(diffs, units, context)
    # The PR changes tests/test_users.py, so it gets notes but no findings.
    assert findings == []
    note = next(n for n in notes if n.file_path == "app/users.py")
    # get_user appears in the changed test file, so it is not reported as missing.
    assert "get_user" not in note.symbols
    assert "load_config" in note.symbols
    assert "add_item" in note.symbols
    assert all(n.file_path != "tests/test_users.py" for n in notes)


def test_missing_test_heuristic_reports_code_without_test_changes():
    code = "def load_profile(user_id):\n    return str(user_id)\n"
    path = "src/app/profile.py"
    fd = _add_fd(path, code.splitlines())
    units = {path: parse_python_units(code)[0]}
    findings, _ = scan_missing_tests([fd], units, {path: code})
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "missing-test"
    assert finding.line == 1
    assert finding.confidence >= 0.5


def test_missing_test_heuristic_skips_demo_and_vulnerable_paths():
    code = "def demo_helper(value):\n    return str(value)\n"
    for path in (
        "src/examples/demo.py",
        "vulnerability-examples/unsafe.py",
        "app_vulnerable.py",
        "security-demo/vulnerable/ssrf.py",
        "src/include/handlers/vuln/cmd_inject.py",
    ):
        fd = _add_fd(path, code.splitlines())
        units = {path: parse_python_units(code)[0]}
        findings, _ = scan_missing_tests([fd], units, {path: code})
        assert findings == [], path


def test_missing_test_heuristic_skips_files_outside_src_packages():
    code = "def fetch(value):\n    return str(value)\n"
    for path in ("main.py", "app/main.py", "agent/probes.py"):
        fd = _add_fd(path, code.splitlines())
        units = {path: parse_python_units(code)[0]}
        findings, _ = scan_missing_tests([fd], units, {path: code})
        assert findings == [], path


def test_complexity_rule_only_flags_new_functions():
    branches = "\n".join(
        f"    if x == {i}:\n        y += {i}" for i in range(1, 17)
    )
    code = "def busy(x):\n    y = 0\n" + branches + "\n    return y\n"
    lines = code.splitlines()
    added = {i: line for i, line in enumerate(lines, 1)}
    assert "high-complexity" in _rule_ids(analyze_python(code, "app/mod.py", added))
    # A change to one line of an existing complex function is not flagged.
    changed = {2: lines[1]}
    assert "high-complexity" not in _rule_ids(analyze_python(code, "app/mod.py", changed))


def test_dependency_heuristic_flags_unpinned_only(sample_repo):
    diffs = [build_file_diff(entry) for entry in sample_repo.files]
    findings = scan_dependencies(diffs)
    assert len(findings) == 1
    assert findings[0].rule_id == "unpinned-dependency"
    assert findings[0].file_path == "requirements.txt"
    assert findings[0].line == 1
    assert "requests" in findings[0].title
    index = DiffIndex(diffs)
    assert index.is_diff_line("requirements.txt", 1)


def test_dependency_heuristic_flags_insecure_http_url():
    fd = _add_fd(
        "requirements.txt",
        [
            "http://example.com/pkg.whl",
            "git+http://example.com/pkg.git",
            "https://example.com/pkg.whl",
            "requests>=2.0  # inline comment",
        ],
    )
    findings = scan_dependencies([fd])
    pairs = {(f.rule_id, f.line) for f in findings}
    assert ("insecure-dependency-url", 1) in pairs
    assert ("insecure-dependency-url", 2) in pairs
    assert all(line != 3 for _, line in pairs)
    assert ("unpinned-dependency", 4) in pairs


def test_python_ast_skips_assert_rule():
    code = "def test_ok():\n    assert True\n"
    added = {1: "def test_ok():", 2: "    assert True"}
    assert analyze_python(code, "tests/test_x.py", added) == []
    assert analyze_python(code, "app/x.py", added) == []


def test_bandit_skips_noisy_rules(settings):
    code = (
        "import pickle\nimport subprocess\n\n"
        "def run(code):\n"
        "    subprocess.run(['ls', '-l'])\n"
        "    return subprocess.run([code])\n"
    )
    fd = _add_fd("app/run.py", code.splitlines())
    findings, statuses, _ = run_external_tools([fd], {"app/run.py": code}, settings)
    if statuses.get("bandit") != "ok":
        pytest.skip("bandit is not installed")
    ids = {f.rule_id for f in findings}
    assert not ids & {"bandit-B101", "bandit-B403", "bandit-B404", "bandit-B603", "bandit-B607"}


def test_ruff_skips_whitespace_style_rules(settings):
    code = "import warnings\n\ndef add(a, b):\n    warnings.warn('old', DeprecationWarning)\n    return a + b"
    fd = _add_fd("app/calc.py", code.splitlines())
    findings, statuses, _ = run_external_tools([fd], {"app/calc.py": code}, settings)
    if statuses.get("ruff") != "ok":
        pytest.skip("ruff is not installed")
    ids = {f.rule_id for f in findings}
    assert "ruff-W292" not in ids
    assert "ruff-B028" not in ids


def test_bandit_skips_sql_extra_rule_in_tests(settings):
    code = 'def test_q(qs, user_input):\n    assert qs.extra(where=["id = " + user_input])\n'
    fd = _add_fd("tests/test_query.py", code.splitlines())
    findings, statuses, _ = run_external_tools(
        [fd], {"tests/test_query.py": code}, settings
    )
    if statuses.get("bandit") != "ok":
        pytest.skip("bandit is not installed")
    assert "bandit-B610" not in {f.rule_id for f in findings}


def test_gitleaks_chunks_split_by_count_and_size(monkeypatch, tmp_path):
    files = {}
    for i in range(5):
        path = tmp_path / f"file{i}.py"
        path.write_text("x = 1\n" * 20, encoding="utf-8")
        files[f"pkg/file{i}.py"] = str(path)
    monkeypatch.setattr(tools_module, "GITLEAKS_CHUNK_FILES", 2)
    chunks = tools_module._gitleaks_chunks(files)
    assert [len(chunk) for chunk in chunks] == [2, 2, 1]
    assert all(len(chunk) <= 2 for chunk in chunks)
    monkeypatch.setattr(tools_module, "GITLEAKS_CHUNK_FILES", 8)
    monkeypatch.setattr(tools_module, "GITLEAKS_CHUNK_BYTES", 60)
    chunks = tools_module._gitleaks_chunks(files)
    assert sum(len(chunk) for chunk in chunks) == 5
    assert all(len(chunk) == 1 for chunk in chunks)


def test_gitleaks_chunked_scan_finds_secrets(settings, monkeypatch):
    monkeypatch.setattr(tools_module, "GITLEAKS_CHUNK_FILES", 1)
    key = 'AWS_ACCESS_KEY_ID = "AKIAQ5T7Z3XK2MNPQRST"\n'
    clean = "def add(a, b):\n    return a + b\n"
    files = {
        "app/clean.py": clean,
        "app/key.py": key,
    }
    diffs = [
        build_file_diff({"filename": path, "status": "added", "patch": added_file_patch(text.splitlines())})
        for path, text in files.items()
    ]
    findings, statuses, _ = run_external_tools(diffs, files, settings)
    if statuses.get("gitleaks") != "ok":
        pytest.skip("gitleaks is not installed")
    assert any(f.source.value == "gitleaks" and f.file_path == "app/key.py" for f in findings)


def test_external_tools_ignore_context_lines_and_test_asserts(settings):
    patch = "@@ -1,2 +1,2 @@\n import os\n+x = 1\n"
    source_fd = build_file_diff({"filename": "app/mod.py", "patch": patch})
    test_fd = _add_fd("tests/test_mod.py", ["def test_ok():", "    assert True"])
    contents = {
        "app/mod.py": "import os\nx = 1\n",
        "tests/test_mod.py": "def test_ok():\n    assert True\n",
    }
    findings, statuses, _ = run_external_tools([source_fd, test_fd], contents, settings)
    # The unused import on unchanged line 1 must not be reported.
    assert all(not (f.file_path == "app/mod.py" and f.line == 1) for f in findings)
    if statuses.get("bandit") == "ok":
        assert not any(f.rule_id == "bandit-B101" for f in findings)


def test_make_patch_roundtrip_matches_sources():
    old_lines = OLD_USERS.splitlines()
    new_lines = NEW_USERS.splitlines()
    fd = build_file_diff({"filename": "app/users.py", "patch": make_patch(old_lines, new_lines)})
    added = [ln.content for hunk in fd.hunks for ln in hunk.lines if ln.kind == "add"]
    deleted = [ln.content for hunk in fd.hunks for ln in hunk.lines if ln.kind == "del"]
    assert added == new_lines
    assert deleted == old_lines
    content = "\n".join(added)
    assert "get_user" in content and "hunter2secret" in content
