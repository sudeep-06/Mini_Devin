"""Tree-sitter based parsing for JavaScript, TypeScript, JSX and TSX."""

from __future__ import annotations

import re

from app.parsers.common import CodeUnit, fill_text_body_hashes

_LANG_MAP = {
    "javascript": "javascript",
    "jsx": "javascript",
    "typescript": "typescript",
    "tsx": "tsx",
}


def _kind_value(kind: object) -> str:
    value = getattr(kind, "value", kind)
    return str(value or "").lower()


def _units_from_pack(content: str, lang: str) -> list[CodeUnit]:
    import tree_sitter_language_pack as pack

    result = pack.process(content, pack.ProcessConfig(language=lang))
    units: list[CodeUnit] = []

    def visit(items: list[object], parent: str | None) -> None:
        for item in items or []:
            kind = _kind_value(getattr(item, "kind", ""))
            span = getattr(item, "span", None)
            name = getattr(item, "name", None) or (
                f"anonymous_{getattr(span, 'start_line', 0) + 1}"
            )
            start = int(getattr(span, "start_line", 0)) + 1
            end = int(getattr(span, "end_line", 0)) + 1
            if kind in {"function", "method", "class"}:
                if kind == "class":
                    unit_kind = "class"
                elif parent:
                    unit_kind = "method"
                else:
                    unit_kind = "function"
                units.append(
                    CodeUnit(
                        name=str(name),
                        kind=unit_kind,
                        start_line=start,
                        end_line=max(end, start),
                        parent=parent,
                    )
                )
            visit(getattr(item, "children", None) or [], name if kind == "class" else parent)

    visit(getattr(result, "structure", None) or [], None)
    return units


_JS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("class", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_$][\w$]*)")),
    ("function", re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(")),
    (
        "function",
        re.compile(
            r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
            r"(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)"
        ),
    ),
    (
        "method",
        re.compile(
            r"^\s*(?:public\s+|private\s+|protected\s+|static\s+|async\s+)*"
            r"([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::\s*[^{]+)?\{\s*$"
        ),
    ),
]
_JS_KEYWORDS = {"if", "for", "while", "switch", "catch", "function", "return", "constructor"}


def _brace_end(lines: list[str], start_idx: int) -> int:
    depth = 0
    seen = False
    for idx in range(start_idx, min(len(lines), start_idx + 400)):
        for ch in lines[idx]:
            if ch == "{":
                depth += 1
                seen = True
            elif ch == "}":
                depth -= 1
        if seen and depth <= 0:
            return idx + 1
    return min(len(lines), start_idx + 1)


def _regex_js_units(content: str) -> list[CodeUnit]:
    lines = content.splitlines()
    units: list[CodeUnit] = []
    current_class: str | None = None
    class_end = 0
    for idx, line in enumerate(lines):
        lineno = idx + 1
        if lineno > class_end:
            current_class = None
        matched = False
        for kind, pattern in _JS_PATTERNS:
            m = pattern.match(line)
            if not m:
                continue
            name = m.group(1)
            if kind == "method" and (name in _JS_KEYWORDS or current_class is None):
                continue
            end = _brace_end(lines, idx)
            unit_kind = kind
            if kind == "method" and current_class:
                unit_kind = "method"
            units.append(
                CodeUnit(
                    name=name,
                    kind=unit_kind,
                    start_line=lineno,
                    end_line=end,
                    parent=current_class if kind == "method" else None,
                )
            )
            if kind == "class":
                current_class = name
                class_end = end
            matched = True
            break
        if matched:
            continue
    return units


def parse_js_units(content: str, language: str) -> list[CodeUnit]:
    """Parse JS/TS source into function/class units using Tree-sitter when available."""
    lang = _LANG_MAP.get(language)
    units: list[CodeUnit] = []
    if lang:
        try:
            units = _units_from_pack(content, lang)
        except Exception:
            units = []
    if not units:
        units = _regex_js_units(content)
    return fill_text_body_hashes(units, content)
