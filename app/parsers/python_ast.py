"""Python AST analysis for changed code.

All findings are anchored to added lines of the pull request diff. The parser
never executes analyzed code.
"""

from __future__ import annotations

import ast
import hashlib
import re

from app.models import Category, Finding, Severity, Source
from app.parsers.common import CodeUnit
from app.utils import is_test_path

_MUTABLE_DEFAULT_CALLS = {"list", "dict", "set", "bytearray"}
_SQL_RE = re.compile(r"(?i)\b(?:select|insert|update|delete)\b")
_MATCH_CASE = getattr(ast, "match_case", ())
_TRY_NODES = tuple(t for t in (ast.Try, getattr(ast, "TryStar", None)) if t is not None)


def _complexity(node: ast.AST) -> int:
    score = 1
    for child in ast.walk(node):
        if isinstance(
            child,
            (
                ast.If,
                ast.For,
                ast.AsyncFor,
                ast.While,
                ast.ExceptHandler,
                ast.With,
                ast.AsyncWith,
                ast.IfExp,
                ast.comprehension,
            )
            + ((_MATCH_CASE,) if _MATCH_CASE else ()),
        ):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += max(len(child.values) - 1, 0)
    return score


def _body_hash(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    try:
        dump = ast.dump(
            ast.Module(body=node.body, type_ignores=[]),
            annotate_fields=True,
            include_attributes=False,
        )
    except Exception:
        return ""
    return hashlib.sha256(dump.encode("utf-8")).hexdigest()[:16]


class _UnitCollector(ast.NodeVisitor):
    def __init__(self) -> None:
        self.units: list[CodeUnit] = []
        self.stack: list[tuple[str, bool]] = []

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        end = getattr(node, "end_lineno", node.lineno) or node.lineno
        parent = ".".join(name for name, _ in self.stack) or None
        self.units.append(
            CodeUnit(
                name=node.name,
                kind="class",
                start_line=node.lineno,
                end_line=end,
                parent=parent,
                complexity=_complexity(node),
            )
        )
        self.stack.append((node.name, True))
        self.generic_visit(node)
        self.stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        end = getattr(node, "end_lineno", node.lineno) or node.lineno
        parent = ".".join(name for name, _ in self.stack) or None
        kind = "method" if self.stack and self.stack[-1][1] else "function"
        params = [
            a.arg
            for a in (
                list(node.args.posonlyargs)
                + list(node.args.args)
                + list(node.args.kwonlyargs)
            )
            if a.arg not in {"self", "cls"}
        ]
        self.units.append(
            CodeUnit(
                name=node.name,
                kind=kind,
                start_line=node.lineno,
                end_line=end,
                parent=parent,
                complexity=_complexity(node),
                params=params,
                body_hash=_body_hash(node),
                statement_count=len(node.body),
            )
        )
        self.stack.append((node.name, False))
        self.generic_visit(node)
        self.stack.pop()


def parse_python_units(content: str) -> tuple[list[CodeUnit], ast.AST | None]:
    """Parse Python source into units. Returns (units, tree) or ([], None)."""
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return [], None
    collector = _UnitCollector()
    try:
        collector.visit(tree)
    except RecursionError:
        return [], tree
    return collector.units, tree


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _const_truthy(kw: ast.keyword) -> bool:
    return isinstance(kw.value, ast.Constant) and kw.value.value is True


def _const_false(kw: ast.keyword) -> bool:
    return isinstance(kw.value, ast.Constant) and kw.value.value is False


def _looks_like_sql_built(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return bool(_SQL_RE.search(ast.unparse(node)))
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        left = node.left
        if isinstance(left, ast.Constant) and isinstance(left.value, str):
            return bool(_SQL_RE.search(left.value))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format":
            base = node.func.value
            if isinstance(base, ast.Constant) and isinstance(base.value, str):
                return bool(_SQL_RE.search(base.value))
    return False


def analyze_python(
    content: str,
    file_path: str,
    added_lines: dict[int, str],
    *,
    units: list[CodeUnit] | None = None,
    tree: ast.AST | None = None,
) -> list[Finding]:
    """Run AST-based checks on a Python file, limited to added diff lines."""
    findings: list[Finding] = []
    if tree is None:
        try:
            tree = ast.parse(content)
        except SyntaxError as exc:
            line = exc.lineno or 1
            if line not in added_lines and added_lines:
                line = min(added_lines)
            if line in added_lines:
                findings.append(
                    Finding(
                        title=f"Python syntax error: {exc.msg}",
                        file_path=file_path,
                        line=line,
                        severity=Severity.high,
                        category=Category.bug,
                        cwe=None,
                        source=Source.ast,
                        sources=[Source.ast.value],
                        rule_id="syntax-error",
                        confidence=0.95,
                        explanation=(
                            f"The changed file cannot be parsed as Python: {exc.msg} "
                            f"(line {exc.lineno})."
                        ),
                        suggestion="Fix the syntax error so the module can be imported and parsed.",
                    )
                )
            return findings
        except (ValueError, RecursionError, MemoryError):
            return findings
    if units is None:
        collector = _UnitCollector()
        try:
            collector.visit(tree)
        except RecursionError:
            return findings
        units = collector.units

    def locate(lineno: int, end_lineno: int | None = None) -> int | None:
        if lineno in added_lines:
            return lineno
        end = end_lineno or lineno
        if lineno == end:
            return None
        hits = sorted(ln for ln in added_lines if lineno <= ln <= end)
        return hits[0] if hits else None

    def add(
        title: str,
        line: int | None,
        severity: Severity,
        category: Category,
        rule_id: str,
        explanation: str,
        suggestion: str,
        cwe: str | None = None,
        confidence: float = 0.75,
    ) -> None:
        if line is None:
            return
        findings.append(
            Finding(
                title=title,
                file_path=file_path,
                line=line,
                severity=severity,
                category=category,
                cwe=cwe,
                source=Source.ast,
                sources=[Source.ast.value],
                rule_id=rule_id,
                confidence=confidence,
                explanation=explanation,
                suggestion=suggestion,
            )
        )

    # --- exception handling ------------------------------------------------
    for node in ast.walk(tree):
        if not isinstance(node, ast.ExceptHandler):
            continue
        line = locate(node.lineno, getattr(node, "end_lineno", node.lineno))
        if line is None:
            continue
        body_is_pass = len(node.body) == 1 and (
            isinstance(node.body[0], ast.Pass)
            or (
                isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and node.body[0].value.value is Ellipsis
            )
        )
        if node.type is None:
            add(
                "Bare except clause catches everything",
                line,
                Severity.medium,
                Category.error_handling,
                "bare-except",
                "A bare `except:` also catches KeyboardInterrupt and SystemExit, "
                "and hides programming errors.",
                "Catch specific exceptions (for example `except ValueError:`) and handle them.",
                cwe="CWE-396",
            )
        elif body_is_pass:
            type_name = _dotted(node.type) or "Exception"
            add(
                "Exception is silently swallowed",
                line,
                Severity.low,
                Category.error_handling,
                "swallowed-exception",
                f"`except {type_name}: pass` hides failures and makes debugging hard.",
                "Log the exception or re-raise it, or handle a specific error.",
                cwe="CWE-390",
                confidence=0.65,
            )

    # --- functions: mutable defaults and complexity ------------------------
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        defaults = list(node.args.defaults) + [
            d for d in node.args.kw_defaults if d is not None
        ]
        for default in defaults:
            mutable = isinstance(default, (ast.List, ast.Dict, ast.Set)) or (
                isinstance(default, ast.Call)
                and isinstance(default.func, ast.Name)
                and default.func.id in _MUTABLE_DEFAULT_CALLS
            )
            if not mutable:
                continue
            d_line = getattr(default, "lineno", node.lineno)
            line = locate(d_line, getattr(default, "end_lineno", d_line)) or locate(
                node.lineno, node.end_lineno
            )
            add(
                f"Mutable default argument in `{node.name}`",
                line,
                Severity.medium,
                Category.bug,
                "mutable-default",
                "A mutable default argument is created once and shared between calls, "
                "so one call can change the default seen by later calls.",
                "Use `None` as the default and create a new list/dict/set inside the function.",
            )

    for unit in units:
        if unit.kind == "class":
            continue
        if not unit.intersects(added_lines):
            continue
        # Only flag complexity in functions added by this PR. A modified line in
        # an old, complex function is not a defect the author introduced.
        if unit.complexity > 15 and unit.start_line in added_lines:
            line = unit.preferred_line(added_lines)
            add(
                f"High cyclomatic complexity ({unit.complexity}) in `{unit.name}`",
                line,
                Severity.medium,
                Category.code_quality,
                "high-complexity",
                f"`{unit.name}` has a cyclomatic complexity of about {unit.complexity}. "
                "Complex functions are harder to test and easier to break.",
                "Split the function into smaller helpers or simplify nested branches.",
                confidence=0.6,
            )

    # --- bug-prone control flow and aliasing -------------------------------
    for fn in ast.walk(tree):
        if not isinstance(fn, ast.AsyncFunctionDef) or fn.name != "aclose":
            continue
        reported = False
        for node in ast.walk(fn):
            if not isinstance(node, ast.If) or reported:
                continue
            test = node.test
            if not (
                isinstance(test, ast.UnaryOp)
                and isinstance(test.op, ast.Not)
                and isinstance(test.operand, ast.Call)
                and isinstance(test.operand.func, ast.Attribute)
                and test.operand.func.attr == "is_closing"
            ):
                continue
            for stmt in node.body:
                if not isinstance(stmt, _TRY_NODES) or not stmt.finalbody:
                    continue
                final_attrs: set[str] = set()
                for sub in stmt.finalbody:
                    for call in ast.walk(sub):
                        if isinstance(call, ast.Call):
                            name = _dotted(call.func)
                            if name:
                                final_attrs.add(name.rsplit(".", 1)[-1])
                if not final_attrs & {"abort", "cancel_shielded_checkpoint"}:
                    continue
                line = locate(stmt.lineno, getattr(stmt, "end_lineno", stmt.lineno))
                add(
                    "Close cleanup is skipped when the transport is already closing",
                    line,
                    Severity.medium,
                    Category.bug,
                    "close-guard-skips-cleanup",
                    "The abort/finally cleanup runs only inside `if not ...is_closing()`. "
                    "A concurrent or repeated `aclose()` skips the block and can return "
                    "before the transport finishes closing.",
                    "Run the abort and shielded checkpoint outside the `is_closing()` "
                    "guard, or share one close task between callers.",
                    confidence=0.7,
                )
                reported = True
                break

    _mutating_methods = {
        "add", "append", "clear", "discard", "extend", "insert", "pop",
        "remove", "setdefault", "sort", "reverse", "update",
    }

    def _is_attr_alias(value: ast.expr) -> bool:
        if isinstance(value, ast.Attribute):
            return True
        if isinstance(value, ast.BoolOp):
            attrs = [v for v in value.values if isinstance(v, ast.Attribute)]
            others = [v for v in value.values if not isinstance(v, ast.Attribute)]
            return bool(attrs) and all(
                isinstance(o, ast.Call)
                and _dotted(o.func) in {"set", "list", "dict", "frozenset", "tuple"}
                for o in others
            )
        return False

    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        aliases: dict[str, int] = {}
        for node in ast.walk(fn):
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and _is_attr_alias(node.value)
            ):
                aliases[node.targets[0].id] = node.lineno
        if not aliases:
            continue
        for node in ast.walk(fn):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
            ):
                continue
            name = node.func.value.id
            if name not in aliases or node.func.attr not in _mutating_methods:
                continue
            if node.lineno < aliases[name]:
                continue
            line = locate(node.lineno, getattr(node, "end_lineno", node.lineno)) or locate(
                aliases[name]
            )
            add(
                f"Shared attribute collection mutated through `{name}`",
                line,
                Severity.medium,
                Category.bug,
                "shared-container-mutation",
                f"`{name}` refers to an attribute collection, and `{name}.{node.func.attr}()` "
                "changes that shared object in place. Other readers of the attribute "
                "can then see the changed data.",
                "Copy the collection before changing it, for example `list(obj.items)`, "
                "or use a local set that does not alias the attribute.",
                confidence=0.6,
            )
            aliases.pop(name, None)

    # --- statements --------------------------------------------------------
    is_test = is_test_path(file_path)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            if is_test:
                continue
            line = locate(node.lineno, getattr(node, "end_lineno", node.lineno))
            add(
                "Assert statement may be disabled with -O",
                line,
                Severity.low,
                Category.code_quality,
                "assert-statement",
                "Python removes `assert` statements when run with the `-O` flag, "
                "so they must not enforce runtime checks.",
                "Use an explicit `if not condition: raise ValueError(...)` for runtime checks.",
                confidence=0.6,
            )
        elif isinstance(node, ast.Compare):
            has_identity = any(isinstance(op, (ast.Is, ast.IsNot)) for op in node.ops)
            if has_identity:
                for comp in node.comparators:
                    if isinstance(comp, ast.Constant) and not isinstance(comp.value, bool) and comp.value is not None:
                        line = locate(node.lineno, getattr(node, "end_lineno", node.lineno))
                        add(
                            "Identity comparison with a literal",
                            line,
                            Severity.low,
                            Category.bug,
                            "identity-literal",
                            "`is` compares object identity. Small strings or numbers can be "
                            "interned in one place and not another, so the result is unreliable.",
                            "Use `==` to compare values. Keep `is` only for `None`, `True`, or `False`.",
                            confidence=0.55,
                        )
                        break
        elif isinstance(node, _TRY_NODES) and node.finalbody:
            for stmt in node.finalbody:
                if isinstance(stmt, (ast.Return, ast.Break, ast.Continue)):
                    line = locate(stmt.lineno, getattr(stmt, "end_lineno", stmt.lineno))
                    add(
                        "Control flow statement in `finally` suppresses exceptions",
                        line,
                        Severity.medium,
                        Category.bug,
                        "finally-control-flow",
                        "A `return`, `break`, or `continue` inside `finally` discards any "
                        "exception that is in flight and hides the real failure.",
                        "Move the control flow statement out of the `finally` block.",
                    )
        elif isinstance(node, ast.ImportFrom):
            if any(alias.name == "*" for alias in node.names):
                line = locate(node.lineno, getattr(node, "end_lineno", node.lineno))
                add(
                    "Wildcard import hides names",
                    line,
                    Severity.low,
                    Category.code_quality,
                    "wildcard-import",
                    "`from ... import *` hides where names come from and can silently overwrite "
                    "existing names.",
                    "Import only the names that are used.",
                    confidence=0.6,
                )

    # --- calls -------------------------------------------------------------
    _http_funcs = {
        "requests.get", "requests.post", "requests.put", "requests.delete",
        "requests.patch", "requests.request", "requests.head", "requests.options",
        "httpx.get", "httpx.post", "httpx.put", "httpx.delete", "httpx.patch",
    }
    # Simple local dataflow: names assigned a dynamically built SQL string.
    sql_vars: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _looks_like_sql_built(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    sql_vars.add(target.id)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        full = _dotted(node.func)
        if not full:
            continue
        line = locate(node.lineno, getattr(node, "end_lineno", node.lineno))
        if line is None:
            continue
        keywords = {kw.arg: kw for kw in node.keywords if kw.arg}

        if full in {"eval", "exec"}:
            add(
                f"Dangerous use of `{full}`",
                line,
                Severity.high,
                Category.security,
                "code-injection",
                f"`{full}` runs arbitrary Python code built from its input. Untrusted input "
                "leads to remote code execution.",
                "Avoid dynamic execution. Use `ast.literal_eval` for literals or explicit parsing.",
                cwe="CWE-95",
                confidence=0.85,
            )
        elif full in {
            "pickle.load", "pickle.loads", "_pickle.loads", "cPickle.loads",
            "marshal.loads", "dill.loads", "dill.load",
        }:
            add(
                "Unsafe deserialization",
                line,
                Severity.high,
                Category.security,
                "unsafe-deserialization",
                f"`{full}` can execute arbitrary code when the input is attacker-controlled.",
                "Use a safe format such as JSON, or verify a cryptographic signature before loading.",
                cwe="CWE-502",
                confidence=0.85,
            )
        elif full == "os.system":
            add(
                "Shell command execution with os.system",
                line,
                Severity.high,
                Category.security,
                "command-injection",
                "`os.system` passes the string to a shell. Untrusted input allows command injection.",
                "Use `subprocess.run([...], shell=False)` with an argument list.",
                cwe="CWE-78",
                confidence=0.85,
            )
        elif full.startswith("subprocess.") and "shell" in keywords and _const_truthy(keywords["shell"]):
            add(
                "Subprocess call with shell=True",
                line,
                Severity.high,
                Category.security,
                "command-injection",
                "`shell=True` lets shell metacharacters in arguments run extra commands.",
                "Pass an argument list and keep `shell=False`.",
                cwe="CWE-78",
                confidence=0.85,
            )
        elif full == "tempfile.mktemp":
            add(
                "Insecure temporary file with tempfile.mktemp",
                line,
                Severity.medium,
                Category.security,
                "insecure-tempfile",
                "`tempfile.mktemp` is deprecated because the file name can be guessed and "
                "taken by an attacker before the file is created.",
                "Use `tempfile.NamedTemporaryFile` or `tempfile.TemporaryDirectory`.",
                cwe="CWE-377",
                confidence=0.8,
            )
        elif full in {"hashlib.md5", "hashlib.sha1"} or full in {"md5", "sha1"}:
            add(
                f"Weak hash algorithm `{full}`",
                line,
                Severity.medium,
                Category.security,
                "weak-hash",
                "MD5 and SHA-1 are broken for security uses such as passwords or signatures.",
                "Use SHA-256 or better, and use `hashlib.scrypt`/`bcrypt`/`argon2` for passwords.",
                cwe="CWE-328",
                confidence=0.8,
            )
        elif full in _http_funcs and "verify" in keywords and _const_false(keywords["verify"]):
            add(
                "TLS certificate verification disabled",
                line,
                Severity.medium,
                Category.security,
                "tls-verify-disabled",
                "`verify=False` disables certificate checks, so traffic can be intercepted "
                "by a man-in-the-middle.",
                "Remove `verify=False` and configure a CA bundle path if needed.",
                cwe="CWE-295",
                confidence=0.85,
            )
        elif full == "yaml.load":
            loader = keywords.get("Loader")
            loader_name = _dotted(loader.value) if loader is not None else ""
            loader_short = loader_name.rsplit(".", 1)[-1]
            if loader_short not in {"SafeLoader", "CSafeLoader", "BaseLoader"}:
                add(
                    "Unsafe YAML load",
                    line,
                    Severity.high,
                    Category.security,
                    "unsafe-deserialization",
                    "`yaml.load` without a safe loader can construct arbitrary Python objects.",
                    "Use `yaml.safe_load(data)` or pass `Loader=yaml.SafeLoader`.",
                    cwe="CWE-502",
                    confidence=0.85,
                )
        elif full.endswith(".execute") or full == "execute":
            first_arg = node.args[0] if node.args else None
            sql_built = first_arg is not None and (
                _looks_like_sql_built(first_arg)
                or (isinstance(first_arg, ast.Name) and first_arg.id in sql_vars)
            )
            if sql_built:
                add(
                    "Possible SQL injection",
                    line,
                    Severity.high,
                    Category.security,
                    "sql-injection",
                    "The SQL statement is built with string formatting or concatenation. "
                    "Untrusted input can change the query.",
                    "Use parameterized queries with placeholders (for example `execute(sql, params)`).",
                    cwe="CWE-89",
                    confidence=0.8,
                )

    # --- duplicated function bodies ---------------------------------------
    groups: dict[str, list[CodeUnit]] = {}
    for unit in units:
        if unit.kind == "class" or not unit.body_hash:
            continue
        if unit.statement_count < 3:
            continue
        groups.setdefault(unit.body_hash, []).append(unit)
    reported_dupes = 0
    for group in groups.values():
        if len(group) < 2 or reported_dupes >= 8:
            continue
        for unit in group:
            if not unit.intersects(added_lines):
                continue
            # Same-named methods in sibling classes (for example backend close
            # handlers) are expected to share a body, so they are not duplicates.
            other = next(
                (
                    u for u in group
                    if u.start_line != unit.start_line and u.name != unit.name
                ),
                None,
            )
            if other is None:
                continue
            line = unit.preferred_line(added_lines)
            add(
                f"Duplicated logic in `{unit.name}` and `{other.name}`",
                line,
                Severity.medium,
                Category.code_quality,
                "duplicate-code",
                f"`{unit.name}` (line {unit.start_line}) has the same body as "
                f"`{other.name}` (line {other.start_line}). A fix in one copy can be missed "
                "in the other.",
                "Extract the shared logic into one helper and call it from both places.",
                cwe="CWE-1041",
                confidence=0.65,
            )
            reported_dupes += 1
            break

    return findings
