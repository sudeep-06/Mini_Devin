"""Streamlit dashboard for Mini Devin.

Pages: Dashboard, PR Analyzer, Code Changes Explorer, Review Findings,
Security Analysis, Missing Test Analysis, Review Reports.
"""

from __future__ import annotations

import html
import os
from typing import Any

import pandas as pd
import streamlit as st

from app.config import Settings
from app.models import SEVERITY_ORDER, SEVERITY_RANK, ReviewReport
from app.report import generate_json, generate_markdown
from app.ui_client import ApiBackend, BackendError, LocalBackend
from app.utils import CODE_LANGUAGES, InvalidInputError, language_for_path, parse_github_url

PAGE_DASHBOARD = "Dashboard"
PAGE_ANALYZER = "PR Analyzer"
PAGE_CHANGES = "Code Changes Explorer"
PAGE_FINDINGS = "Review Findings"
PAGE_SECURITY = "Security Analysis"
PAGE_TESTS = "Missing Test Analysis"
PAGE_REPORTS = "Review Reports"
PAGES = [
    PAGE_DASHBOARD,
    PAGE_ANALYZER,
    PAGE_CHANGES,
    PAGE_FINDINGS,
    PAGE_SECURITY,
    PAGE_TESTS,
    PAGE_REPORTS,
]
SEVERITIES = list(SEVERITY_ORDER)
_CODE_FENCE_LANGS = {
    "python", "javascript", "typescript", "jsx", "tsx", "go", "java", "ruby", "rust", "c",
    "cpp", "csharp", "php", "kotlin", "swift", "bash", "yaml", "json", "toml", "sql",
    "html", "css", "markdown", "dockerfile",
}

_CSS = """
<style>
.md-badge {
    display: inline-block; padding: 2px 9px; border-radius: 10px;
    font-size: 0.72rem; font-weight: 700; letter-spacing: 0.03em;
    color: #ffffff; margin-right: 4px; vertical-align: middle;
}
.md-critical { background-color: #8b0000; }
.md-high { background-color: #d9480f; }
.md-medium { background-color: #9c6b00; }
.md-low { background-color: #2b6cb0; }
.md-cat { background-color: #495057; }
.md-cwe { background-color: #5f3dc4; }
.md-title { font-weight: 600; font-size: 1.02rem; }
.md-diff-wrap { max-height: 70vh; overflow: auto; border: 1px solid rgba(128,128,128,0.35);
    border-radius: 8px; margin-top: 8px; }
.md-diff { width: 100%; border-collapse: collapse; font-family: ui-monospace, SFMono-Regular,
    Menlo, Consolas, monospace; font-size: 0.82rem; }
.md-diff th { position: sticky; top: 0; background: rgba(128,128,128,0.18);
    text-align: left; padding: 4px 8px; z-index: 1; }
.md-diff td { padding: 1px 8px; vertical-align: top; white-space: pre; }
.md-diff .md-ln { width: 48px; text-align: right; color: rgba(128,128,128,0.95);
    user-select: none; border-right: 1px solid rgba(128,128,128,0.2); }
.md-diff .md-mark { width: 18px; user-select: none; font-weight: 700; }
.md-diff .md-code { white-space: pre-wrap; word-break: break-word; }
.md-diff tr.md-add td { background-color: rgba(46, 160, 67, 0.16); }
.md-diff tr.md-del td { background-color: rgba(248, 81, 73, 0.16); }
.md-diff tr.md-hunk td { background-color: rgba(56, 139, 253, 0.16);
    color: rgba(120, 170, 255, 0.95); padding: 3px 8px; }
</style>
"""


# ----------------------------------------------------------------- helpers
def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""))


def _code_inline(text: Any) -> str:
    return "`" + str(text or "").replace("`", "'") + "`"


def _secret_or_env(key: str, default: str = "") -> str:
    value = os.environ.get(key)
    if value:
        return value
    try:
        secret = st.secrets.get(key, default)  # type: ignore[union-attr]
        return str(secret) if secret else default
    except Exception:
        return default


def _get_backend() -> Any:
    api_url = _secret_or_env("MINI_DEVIN_API_URL").strip()
    key = f"api:{api_url}" if api_url else "local"
    cached = st.session_state.get("_backend")
    if cached and cached[0] == key:
        return cached[1]
    backend: Any = ApiBackend(api_url) if api_url else LocalBackend(Settings())
    st.session_state["_backend"] = (key, backend)
    return backend


def _badge_html(value: str, css_class: str) -> str:
    return f'<span class="md-badge {css_class}">{_esc(value)}</span>'


def _render_finding(finding: dict[str, Any]) -> None:
    severity = str(finding.get("severity") or "low")
    with st.container(border=True):
        parts = [
            _badge_html(severity.upper(), f"md-{severity}" if severity in SEVERITIES else "md-low"),
            _badge_html(str(finding.get("category") or ""), "md-cat"),
        ]
        if finding.get("cwe"):
            parts.append(_badge_html(str(finding["cwe"]), "md-cwe"))
        parts.append(f'<span class="md-title">{_esc(finding.get("title") or "Issue")}</span>')
        st.markdown(" ".join(parts), unsafe_allow_html=True)
        st.markdown(
            f"**Location:** {_code_inline(finding.get('file_path'))}:{finding.get('line')}"
        )
        st.markdown(f"**Explanation:** {finding.get('explanation') or '_No explanation provided._'}")
        evidence = finding.get("evidence") or ""
        if evidence:
            lang = language_for_path(str(finding.get("file_path") or ""))
            st.code(evidence, language=lang if lang in _CODE_FENCE_LANGS else None)
        st.markdown(
            f"**Suggested fix:** {finding.get('suggestion') or '_Review this line and apply the safer pattern._'}"
        )
        sources = ", ".join(finding.get("sources") or [finding.get("source") or ""])
        meta = f"Confidence: {float(finding.get('confidence') or 0):.2f} · Detected by: {sources}"
        if finding.get("rule_id"):
            meta += f" · Rule: {finding['rule_id']}"
        st.caption(meta)


def _render_report_summary(report: dict[str, Any]) -> None:
    pr = report.get("pr") or {}
    stats = report.get("stats") or {}
    counts = report.get("counts") or {}
    st.markdown(
        f"**{_esc(pr.get('owner'))}/{_esc(pr.get('repo'))} #{_esc(pr.get('number'))}** - "
        f"{_esc(pr.get('title') or '(no title)')}  \n"
        f"Author: {_esc(pr.get('author') or 'unknown')} · Commit: "
        f"{_code_inline(str(pr.get('head_sha') or '')[:12] or 'n/a')} · Review ID: "
        f"{_code_inline(report.get('id'))}"
    )
    cols = st.columns(4)
    cols[0].metric("Overall risk", str(report.get("overall_risk") or "none").upper())
    cols[1].metric("Findings", len(report.get("findings") or []))
    cols[2].metric("Files analyzed", stats.get("files_analyzed", 0))
    cols[3].metric("Duration", f"{stats.get('duration_ms', 0) / 1000:.1f} s")
    st.write(report.get("summary") or "")
    sev_cols = st.columns(4)
    for col, sev in zip(sev_cols, SEVERITIES, strict=True):
        col.metric(sev.capitalize(), counts.get(sev, 0))
    warnings = report.get("warnings") or []
    if warnings:
        with st.expander(f"Warnings ({len(warnings)})"):
            for warning in warnings:
                st.warning(warning)
    llm = report.get("llm") or {}
    st.caption(
        f"LLM: {llm.get('provider', 'none')}"
        + (f" ({llm.get('model')})" if llm.get("model") else "")
        + f" · used={str(bool(llm.get('used'))).lower()}"
        + (f" · {llm.get('note')}" if llm.get("note") else "")
    )


def _current_report(backend: Any) -> dict[str, Any] | None:
    report = st.session_state.get("current_report")
    if report:
        return report
    try:
        reviews = backend.list_reviews(limit=100)
    except BackendError as exc:
        st.error(str(exc))
        return None
    if not reviews:
        st.info(
            "No review selected yet. Open **PR Analyzer** and analyze a pull request, "
            "or run `python -m app.cli review <pr-url>`."
        )
        return None
    labels = {
        f"{str(r.get('created_at', ''))[:19].replace('T', ' ')} · {r.get('repo')} "
        f"#{r.get('pr_number')} · {r.get('overall_risk')} · {r.get('total_findings')} findings": r["id"]
        for r in reviews
    }
    picked = st.selectbox("Load a previous review", list(labels.keys()), key="load_prev_review")
    try:
        report = backend.get_report(labels[picked])
    except BackendError as exc:
        st.error(str(exc))
        return None
    if report:
        st.session_state["current_report"] = report
        st.session_state["current_report_id"] = report.get("id")
    return report


# ------------------------------------------------------------------- pages
def page_dashboard(backend: Any) -> None:
    st.title("Dashboard")
    st.caption(
        "AI-powered review for GitHub pull requests: bugs, security, code quality and missing tests."
    )
    try:
        stats = backend.stats()
    except BackendError as exc:
        st.error(str(exc))
        return
    sev = stats.get("by_severity") or {}
    top = st.columns(4)
    top[0].metric("Reviews", stats.get("total_reviews", 0))
    top[1].metric("Total findings", stats.get("total_findings", 0))
    top[2].metric("Critical + High", int(sev.get("critical", 0)) + int(sev.get("high", 0)))
    top[3].metric("Avg review time", f"{stats.get('avg_duration_ms', 0) / 1000:.1f} s")

    left, right = st.columns([3, 2])
    with left:
        st.subheader("Findings by severity")
        df = pd.DataFrame(
            {"Count": [int(sev.get(s, 0)) for s in SEVERITIES]},
            index=[s.capitalize() for s in SEVERITIES],
        )
        st.bar_chart(df)
        st.subheader("Recent reviews")
        try:
            reviews = backend.list_reviews(limit=10)
        except BackendError as exc:
            st.error(str(exc))
            reviews = []
        if reviews:
            rows = [
                {
                    "Created": str(r.get("created_at", ""))[:19].replace("T", " "),
                    "PR": f"{r.get('repo')} #{r.get('pr_number')}",
                    "Title": r.get("title", ""),
                    "Risk": r.get("overall_risk", "none"),
                    "Findings": r.get("total_findings", 0),
                    "Review ID": r.get("id", ""),
                }
                for r in reviews
            ]
            st.dataframe(rows, hide_index=True)
        else:
            st.info("No reviews yet. Go to **PR Analyzer** and analyze a pull request.")
    with right:
        st.subheader("Findings by category")
        cats = stats.get("by_category") or {}
        if cats:
            st.dataframe(
                [{"Category": k, "Count": v} for k, v in cats.items()], hide_index=True
            )
        else:
            st.caption("No findings recorded yet.")
        st.subheader("System status")
        try:
            health = backend.health()
        except BackendError as exc:
            st.error(str(exc))
            return
        st.write(f"Mode: **{health.get('mode', backend.mode)}**")
        llm = health.get("llm") or {}
        st.write(
            f"LLM: **{llm.get('provider', 'none')}**"
            + (f" ({llm.get('model')})" if llm.get("model") else "")
        )
        if llm.get("note"):
            st.caption(llm["note"])
        if health.get("embeddings"):
            st.caption(f"Dedup similarity: {health['embeddings']}")
        tools = health.get("tools") or {}
        if tools:
            st.write("Tools: " + ", ".join(f"{k}: {v}" for k, v in tools.items()))


def page_analyzer(backend: Any) -> None:
    st.title("Pull Request Analyzer")
    st.write(
        "Paste a public GitHub Pull Request URL. Mini Devin fetches the diff, analyzes the "
        "changed files, runs the LLM reviewer when available, and validates every finding "
        "against the diff."
    )
    with st.form("analyze_pr_form"):
        pr_url = st.text_input(
            "Pull Request URL",
            placeholder="https://github.com/owner/repo/pull/123",
            label_visibility="collapsed",
        )
        submitted = st.form_submit_button("Analyze Pull Request", type="primary")
    if submitted:
        url = (pr_url or "").strip()
        try:
            parsed = parse_github_url(url)
        except InvalidInputError as exc:
            st.error(str(exc))
            return
        if parsed.kind != "pr":
            st.error(
                "Provide a Pull Request URL, for example https://github.com/owner/repo/pull/123."
            )
            return
        st.session_state.pop("current_report", None)
        with st.spinner("Running the review pipeline. This can take from a few seconds to a minute."):
            try:
                report = backend.review(url)
            except BackendError as exc:
                st.error(str(exc))
                return
        st.session_state["current_report"] = report
        st.session_state["current_report_id"] = report.get("id")
        st.success(f"Review complete: {report.get('id')}")
    report = st.session_state.get("current_report")
    if report:
        st.divider()
        _render_report_summary(report)
        st.caption(
            "Use the sidebar pages to explore code changes, findings, security analysis, "
            "missing tests and downloadable reports."
        )


def page_code_changes(backend: Any) -> None:
    st.title("Code Changes Explorer")
    report = _current_report(backend)
    if not report:
        return
    files = report.get("files") or []
    if not files:
        st.info("No changed files were retrieved for this review.")
        return
    options: dict[str, dict[str, Any]] = {}
    for fd in files:
        label = (
            f"{fd.get('path')}  ({fd.get('status')}, +{fd.get('additions', 0)} "
            f"-{fd.get('deletions', 0)}, {fd.get('language', 'other')})"
        )
        options[label] = fd
    picked = st.selectbox("Changed file", list(options.keys()))
    fd = options[picked]
    meta = st.columns(5)
    meta[0].metric("Status", str(fd.get("status", "")).capitalize())
    meta[1].metric("Additions", fd.get("additions", 0))
    meta[2].metric("Deletions", fd.get("deletions", 0))
    meta[3].metric("Language", str(fd.get("language", "other")))
    meta[4].metric("Test file", "yes" if fd.get("is_test") else "no")
    if fd.get("old_path"):
        st.caption(f"Renamed from {_code_inline(fd.get('old_path'))}")
    if fd.get("truncated"):
        st.warning("The patch for this file was truncated by the size limit.")
    if fd.get("is_binary"):
        st.info("Binary file: diff is not shown.")
        return
    hunks = fd.get("hunks") or []
    if not hunks:
        st.info("No diff hunks are available for this file.")
        return
    rows: list[str] = []
    total = 0
    limit = 1500
    for hunk in hunks:
        header = (
            f"@@ -{hunk.get('old_start')},{hunk.get('old_lines')} "
            f"+{hunk.get('new_start')},{hunk.get('new_lines')} @@ {hunk.get('section') or ''}"
        )
        rows.append(f'<tr class="md-hunk"><td colspan="4">{_esc(header)}</td></tr>')
        for line in hunk.get("lines") or []:
            if total >= limit:
                break
            total += 1
            kind = line.get("kind")
            css = {"add": "md-add", "del": "md-del"}.get(kind, "md-ctx")
            mark = {"add": "+", "del": "-"}.get(kind, " ")
            old_s = "" if line.get("old_line") is None else str(line.get("old_line"))
            new_s = "" if line.get("new_line") is None else str(line.get("new_line"))
            content = _esc(line.get("content", "")) or "&nbsp;"
            rows.append(
                f'<tr class="{css}"><td class="md-ln">{old_s}</td><td class="md-ln">{new_s}</td>'
                f'<td class="md-mark">{mark}</td><td class="md-code">{content}</td></tr>'
            )
        if total >= limit:
            break
    table_html = (
        '<div class="md-diff-wrap"><table class="md-diff"><thead><tr>'
        "<th>Old</th><th>New</th><th></th><th>Code</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></div>"
    )
    st.markdown(table_html, unsafe_allow_html=True)
    if total >= limit:
        st.caption(f"Showing the first {limit} diff lines.")


def page_findings(backend: Any) -> None:
    st.title("Review Findings")
    report = _current_report(backend)
    if not report:
        return
    findings = report.get("findings") or []
    if not findings:
        st.success("No findings for this review.")
        return
    c1, c2, c3 = st.columns([2, 2, 3])
    sev_filter = c1.multiselect("Severity", SEVERITIES, default=SEVERITIES, key="findings_sev")
    all_cats = sorted({str(f.get("category", "")) for f in findings})
    cat_filter = c2.multiselect("Category", all_cats, default=all_cats, key="findings_cat")
    all_files = sorted({str(f.get("file_path", "")) for f in findings})
    file_filter = c3.selectbox("File", ["All files"] + all_files, key="findings_file")
    query = st.text_input("Search title, explanation or file", key="findings_q").strip().lower()
    filtered = []
    for f in findings:
        if f.get("severity") not in sev_filter or f.get("category") not in cat_filter:
            continue
        if file_filter != "All files" and f.get("file_path") != file_filter:
            continue
        if query and query not in " ".join(
            [str(f.get("title", "")), str(f.get("explanation", "")), str(f.get("file_path", ""))]
        ).lower():
            continue
        filtered.append(f)
    filtered.sort(key=lambda f: SEVERITY_RANK.get(str(f.get("severity", "low")), 9))
    st.caption(f"Showing {len(filtered)} of {len(findings)} findings")
    if not filtered:
        st.info("No findings match the current filters.")
        return
    for finding in filtered:
        _render_finding(finding)


def page_security(backend: Any) -> None:
    st.title("Security Analysis")
    report = _current_report(backend)
    if not report:
        return
    security = [f for f in (report.get("findings") or []) if f.get("category") == "security"]
    gitleaks_status = (report.get("tools") or {}).get("gitleaks", "not run")
    cwes: dict[str, int] = {}
    for f in security:
        key = str(f.get("cwe") or "Unmapped")
        cwes[key] = cwes.get(key, 0) + 1
    cols = st.columns(4)
    cols[0].metric("Security findings", len(security))
    cols[1].metric(
        "Critical + High",
        sum(1 for f in security if f.get("severity") in {"critical", "high"}),
    )
    cols[2].metric("Distinct CWEs", len([k for k in cwes if k != "Unmapped"]))
    cols[3].metric("Gitleaks", str(gitleaks_status))
    st.caption(
        "Secret values are redacted from findings, reports and LLM prompts. CWE identifiers "
        "come from deterministic rules, Bandit mappings, or validated LLM output. CVSS scores "
        "are not assigned without enough vulnerability detail."
    )
    if cwes:
        st.subheader("CWE distribution")
        st.dataframe(
            [
                {"CWE": k, "Findings": v}
                for k, v in sorted(cwes.items(), key=lambda kv: (-kv[1], kv[0]))
            ],
            hide_index=True,
        )
    if not security:
        st.success("No security findings for this review.")
        return
    st.subheader("Security findings")
    for finding in sorted(security, key=lambda f: SEVERITY_RANK.get(str(f.get("severity")), 9)):
        _render_finding(finding)


def page_missing_tests(backend: Any) -> None:
    st.title("Missing Test Analysis")
    report = _current_report(backend)
    if not report:
        return
    files = report.get("files") or []
    changed_test_files = [f.get("path") for f in files if f.get("is_test")]
    source_files = [
        f.get("path")
        for f in files
        if not f.get("is_test")
        and f.get("language") in CODE_LANGUAGES
        and f.get("status") != "removed"
    ]
    notes = report.get("missing_test_recommendations") or []
    findings = report.get("findings") or []
    mt_findings = [f for f in findings if f.get("category") == "missing_test"]
    stats = report.get("stats") or {}
    cols = st.columns(4)
    cols[0].metric("Changed test files", len(changed_test_files))
    cols[1].metric("Changed source files", len(source_files))
    cols[2].metric("Missing-test findings", len(mt_findings))
    cols[3].metric("Files analyzed", stats.get("files_analyzed", 0))
    st.caption(
        "Heuristic: a changed function or class counts as tested when its name appears in a "
        "changed or existing test file in this PR."
    )
    st.subheader("Recommendations")
    if notes:
        for note in notes:
            symbols = ", ".join(note.get("symbols") or []) or "changed code"
            st.markdown(
                f"- {_code_inline(note.get('file_path'))} (line {note.get('line', 1)}): "
                f"{_esc(symbols)}. {note.get('reason', '')}"
            )
    elif not mt_findings:
        st.success("No missing-test gaps were detected by the heuristic.")
    if changed_test_files:
        st.subheader("Test files changed in this PR")
        for path in changed_test_files:
            st.markdown(f"- {_code_inline(path)}")
    elif source_files:
        st.info("This PR does not change any test file.")
    if mt_findings:
        st.subheader("Missing-test findings")
        for finding in mt_findings:
            _render_finding(finding)


def page_reports(backend: Any) -> None:
    st.title("Review Reports")
    try:
        reviews = backend.list_reviews(limit=100)
    except BackendError as exc:
        st.error(str(exc))
        return
    if not reviews:
        st.info("No reports yet. Analyze a pull request first.")
        return
    labels = {
        f"{str(r.get('created_at', ''))[:19].replace('T', ' ')} · {r.get('repo')} "
        f"#{r.get('pr_number')} · {r.get('overall_risk')} · {r.get('total_findings')} findings": r["id"]
        for r in reviews
    }
    ids = list(labels.values())
    current = st.session_state.get("current_report") or {}
    default_index = ids.index(current["id"]) if current.get("id") in ids else 0
    picked = st.selectbox(
        "Select a review", list(labels.keys()), index=default_index, key="report_pick"
    )
    try:
        report = backend.get_report(labels[picked])
    except BackendError as exc:
        st.error(str(exc))
        return
    if not report:
        st.warning("Report not found.")
        return
    st.session_state["current_report"] = report
    st.session_state["current_report_id"] = report.get("id")
    try:
        model = ReviewReport.model_validate(report)
        markdown_text = generate_markdown(model)
        json_text = generate_json(model)
    except Exception as exc:
        st.error(f"Could not render this report: {type(exc).__name__}")
        return
    dl1, dl2 = st.columns(2)
    dl1.download_button(
        "Download Markdown",
        data=markdown_text,
        file_name=f"review-{report.get('id')}.md",
        mime="text/markdown",
    )
    dl2.download_button(
        "Download JSON",
        data=json_text,
        file_name=f"review-{report.get('id')}.json",
        mime="application/json",
    )
    _render_report_summary(report)
    tab_md, tab_json = st.tabs(["Markdown report", "JSON"])
    with tab_md:
        st.markdown(markdown_text)
    with tab_json:
        st.code(json_text, language="json")


# -------------------------------------------------------------------- main
def main() -> None:
    st.set_page_config(
        page_title="Mini Devin - AI Code Review",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(_CSS, unsafe_allow_html=True)
    backend = _get_backend()
    with st.sidebar:
        st.title("Mini Devin")
        st.caption("AI-Powered Code Review Agent")
        page = st.radio("Navigation", PAGES, key="nav_page")
        st.divider()
        try:
            health = backend.health()
            llm = health.get("llm") or {}
            st.caption(
                f"Mode: {health.get('mode', backend.mode)} · LLM: {llm.get('provider', 'none')}"
            )
            if llm.get("note"):
                st.caption(llm["note"])
        except BackendError as exc:
            st.caption(f"Backend: {exc}")
        current = st.session_state.get("current_report")
        if current:
            pr = current.get("pr") or {}
            st.caption(
                f"Current review: {pr.get('owner')}/{pr.get('repo')} #{pr.get('number')} · "
                f"{len(current.get('findings') or [])} findings"
            )
            if st.button("Clear current review"):
                st.session_state.pop("current_report", None)
                st.session_state.pop("current_report_id", None)
                st.rerun()
    if page == PAGE_DASHBOARD:
        page_dashboard(backend)
    elif page == PAGE_ANALYZER:
        page_analyzer(backend)
    elif page == PAGE_CHANGES:
        page_code_changes(backend)
    elif page == PAGE_FINDINGS:
        page_findings(backend)
    elif page == PAGE_SECURITY:
        page_security(backend)
    elif page == PAGE_TESTS:
        page_missing_tests(backend)
    elif page == PAGE_REPORTS:
        page_reports(backend)


if __name__ == "__main__":
    main()
