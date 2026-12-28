#!/usr/bin/env python3
"""Evaluation harness for Mini Devin.

Measures precision, recall, false-positive rate, severity accuracy, line-reference
accuracy, duplicate rate, missing-test accuracy and processing time against a
dataset of manually verified findings for public GitHub pull requests.

No results are generated or stored by the repository itself. You must supply a
dataset you verified by hand. See ``evaluation/README.md`` for the format.

Example:
    python scripts/evaluate.py --dataset evaluation/dataset.json
    python scripts/evaluate.py --dataset evaluation/dataset.json --reports-dir saved_reports/
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

BUG_CATEGORIES = {"bug", "logic_error", "runtime_error", "error_handling"}
SECURITY_CATEGORIES = {"security"}
SEVERITIES = {"critical", "high", "medium", "low"}


@dataclass
class Metrics:
    total_prs: int = 0
    expected_total: int = 0
    findings_total: int = 0
    matched_total: int = 0
    false_positives: int = 0
    severity_correct: int = 0
    line_ref_correct: int = 0
    duplicates: int = 0
    durations_ms: list[int] = field(default_factory=list)
    bug_expected: int = 0
    bug_matched: int = 0
    bug_findings: int = 0
    bug_tp: int = 0
    sec_expected: int = 0
    sec_matched: int = 0
    sec_findings: int = 0
    sec_tp: int = 0
    test_expected: int = 0
    test_matched: int = 0
    per_pr: list[dict[str, Any]] = field(default_factory=list)

    def ratio(self, num: int, den: int) -> float | None:
        return round(num / den, 4) if den else None

    def summary(self) -> dict[str, Any]:
        precision = self.ratio(self.matched_total, self.findings_total)
        recall = self.ratio(self.matched_total, self.expected_total)
        fpr = self.ratio(self.false_positives, self.findings_total)
        return {
            "total_prs": self.total_prs,
            "expected_findings": self.expected_total,
            "reported_findings": self.findings_total,
            "matched_findings": self.matched_total,
            "false_positives": self.false_positives,
            "bug_detection_precision": self.ratio(self.bug_tp, self.bug_findings),
            "bug_detection_recall": self.ratio(self.bug_matched, self.bug_expected),
            "security_finding_precision": self.ratio(self.sec_tp, self.sec_findings),
            "security_finding_recall": self.ratio(self.sec_matched, self.sec_expected),
            "overall_precision": precision,
            "overall_recall": recall,
            "false_positive_rate": fpr,
            "severity_classification_accuracy": self.ratio(self.severity_correct, self.matched_total),
            "source_line_reference_accuracy": self.ratio(self.line_ref_correct, self.findings_total),
            "duplicate_finding_rate": self.ratio(self.duplicates, self.findings_total),
            "missing_test_detection_accuracy": self.ratio(self.test_matched, self.test_expected),
            "average_review_processing_time_ms": int(sum(self.durations_ms) / len(self.durations_ms))
            if self.durations_ms
            else None,
        }


def _overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start <= b_end and b_start <= a_end


def _finding_matches(finding: dict[str, Any], expected: dict[str, Any]) -> bool:
    """Match a reported finding to a manually verified issue.

    Rules: same file, overlapping line range (reported line within the expected
    range, or within +/-2 lines when the expected entry has no range), and a
    compatible category (same family or the expected entry names the category).
    """
    if str(finding.get("file_path")) != str(expected.get("file_path")):
        return False
    line = int(finding.get("line") or 0)
    exp_line = int(expected.get("line") or 0)
    exp_end = int(expected.get("end_line") or exp_line)
    start = min(exp_line, exp_end) - 2
    end = max(exp_line, exp_end) + 2
    if not _overlap(line, line, start, end):
        return False
    exp_cat = str(expected.get("category") or "").lower()
    got_cat = str(finding.get("category") or "").lower()
    if exp_cat:
        if exp_cat in SECURITY_CATEGORIES:
            return got_cat in SECURITY_CATEGORIES
        if exp_cat in BUG_CATEGORIES:
            return got_cat in BUG_CATEGORIES
        return got_cat == exp_cat
    return True


def _diff_index_for(report: dict[str, Any]) -> dict[str, set[int]]:
    lines: dict[str, set[int]] = {}
    for fd in report.get("files") or []:
        path = fd.get("path")
        if not path:
            continue
        valid: set[int] = set()
        for hunk in fd.get("hunks") or []:
            for ln in hunk.get("lines") or []:
                if ln.get("new_line") is not None:
                    valid.add(int(ln["new_line"]))
        lines[path] = valid
    return lines


def _count_duplicates(report: dict[str, Any]) -> int:
    seen: set[tuple[str, int, str]] = set()
    dups = 0
    for f in report.get("findings") or []:
        key = (str(f.get("file_path")), int(f.get("line") or 0), str(f.get("category")))
        if key in seen:
            dups += 1
        else:
            seen.add(key)
    return dups


def evaluate_pr(
    entry: dict[str, Any], report: dict[str, Any], duration_ms: int | None, metrics: Metrics
) -> dict[str, Any]:
    metrics.total_prs += 1
    findings = report.get("findings") or []
    expected = entry.get("expected") or []
    line_refs = _diff_index_for(report)

    matched_expected: set[int] = set()
    matched_findings: set[int] = set()
    matched_pair: dict[int, int] = {}
    for i, finding in enumerate(findings):
        for j, exp in enumerate(expected):
            if j in matched_expected:
                continue
            if _finding_matches(finding, exp):
                matched_expected.add(j)
                matched_findings.add(i)
                matched_pair[i] = j
                break

    # Bug metrics
    for j, exp in enumerate(expected):
        cat = str(exp.get("category") or "").lower()
        if cat in BUG_CATEGORIES:
            metrics.bug_expected += 1
            if j in matched_expected:
                metrics.bug_matched += 1
        if cat in SECURITY_CATEGORIES:
            metrics.sec_expected += 1
            if j in matched_expected:
                metrics.sec_matched += 1
        if cat == "missing_test":
            metrics.test_expected += 1
            if j in matched_expected:
                metrics.test_matched += 1

    for i, finding in enumerate(findings):
        cat = str(finding.get("category") or "").lower()
        if cat in BUG_CATEGORIES:
            metrics.bug_findings += 1
            if i in matched_findings:
                metrics.bug_tp += 1
        if cat in SECURITY_CATEGORIES:
            metrics.sec_findings += 1
            if i in matched_findings:
                metrics.sec_tp += 1

    # Severity accuracy on matched pairs
    for i, j in matched_pair.items():
        finding = findings[i]
        matched_exp = expected[j]
        got_sev = str(finding.get("severity") or "").lower()
        exp_sev = str((matched_exp or {}).get("severity") or "").lower()
        if exp_sev in SEVERITIES and got_sev == exp_sev:
            metrics.severity_correct += 1

    # Line-reference accuracy: every reported finding should point to a diff line.
    for finding in findings:
        path = str(finding.get("file_path"))
        line = int(finding.get("line") or 0)
        if line in line_refs.get(path, set()):
            metrics.line_ref_correct += 1

    dups = _count_duplicates(report)
    metrics.duplicates += dups
    metrics.expected_total += len(expected)
    metrics.findings_total += len(findings)
    metrics.matched_total += len(matched_findings)
    metrics.false_positives += len(findings) - len(matched_findings)
    if duration_ms is None:
        duration_ms = int((report.get("stats") or {}).get("duration_ms") or 0)
    if duration_ms:
        metrics.durations_ms.append(int(duration_ms))

    per_pr = {
        "pr_url": entry.get("pr_url"),
        "expected": len(expected),
        "reported": len(findings),
        "matched": len(matched_findings),
        "missed_expected": [expected[j] for j in range(len(expected)) if j not in matched_expected],
        "false_positives": [findings[i] for i in range(len(findings)) if i not in matched_findings],
        "duration_ms": duration_ms,
    }
    metrics.per_pr.append(per_pr)
    return per_pr


def _load_reports_dir(reports_dir: Path) -> dict[str, dict[str, Any]]:
    reports: dict[str, dict[str, Any]] = {}
    for path in sorted(reports_dir.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict) and data.get("id") and data.get("pr"):
            pr_url = str((data.get("pr") or {}).get("url") or "")
            if pr_url:
                reports[pr_url] = data
            reports[str(data["id"])] = data
    return reports


def render_markdown(summary: dict[str, Any], per_pr: list[dict[str, Any]]) -> str:
    lines = ["# Mini Devin Evaluation Results", "", "| Metric | Value |", "|---|---|"]
    for key, value in summary.items():
        shown = "n/a" if value is None else (f"{value:.4f}" if isinstance(value, float) else value)
        lines.append(f"| {key.replace('_', ' ')} | {shown} |")
    lines.append("")
    lines.append("## Per-PR Details")
    for item in per_pr:
        lines.append(f"### `{item['pr_url']}`")
        lines.append(
            f"- expected={item['expected']}, reported={item['reported']}, "
            f"matched={item['matched']}, missed={len(item['missed_expected'])}, "
            f"false_positives={len(item['false_positives'])}, duration_ms={item['duration_ms']}"
        )
        if item["missed_expected"]:
            lines.append("- Missed expected findings:")
            for missed in item["missed_expected"]:
                lines.append(
                    f"  - `{missed.get('file_path')}:{missed.get('line')}` "
                    f"({missed.get('category')}, {missed.get('severity')})"
                )
        if item["false_positives"]:
            lines.append("- False positives:")
            for fp in item["false_positives"]:
                lines.append(
                    f"  - `{fp.get('file_path')}:{fp.get('line')}` "
                    f"[{fp.get('severity')}] {fp.get('title')}"
                )
        lines.append("")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate Mini Devin on manually verified PR findings.")
    parser.add_argument("--dataset", required=True, help="Path to the verified dataset JSON file")
    parser.add_argument(
        "--reports-dir",
        help="Optional directory of saved report JSON files (skips running the pipeline)",
    )
    parser.add_argument("--out", help="Write the results JSON to this path")
    parser.add_argument("--no-llm", action="store_true", help="Disable the LLM while running reviews")
    args = parser.parse_args(argv)

    dataset_path = Path(args.dataset)
    try:
        dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Error: could not read dataset: {exc}", file=sys.stderr)
        return 2
    entries = dataset.get("entries") if isinstance(dataset, dict) else dataset
    if not isinstance(entries, list) or not entries:
        print("Error: dataset must contain a non-empty 'entries' list.", file=sys.stderr)
        return 2

    saved_reports: dict[str, dict[str, Any]] = {}
    if args.reports_dir:
        saved_reports = _load_reports_dir(Path(args.reports_dir))

    pipeline = None
    if not saved_reports:
        from app.config import Settings
        from app.pipeline import ReviewPipeline

        settings = Settings()
        if args.no_llm:
            settings = settings.model_copy(update={"llm_provider": "none"})
        pipeline = ReviewPipeline(settings=settings)

    metrics = Metrics()
    for entry in entries:
        if not isinstance(entry, dict) or not entry.get("pr_url"):
            continue
        pr_url = entry["pr_url"]
        report = saved_reports.get(pr_url)
        duration_ms = None
        if report is None:
            if pipeline is None:
                print(f"Error: no saved report found for {pr_url}", file=sys.stderr)
                return 2
            started = time.perf_counter()
            try:
                result = pipeline.run(pr_url)
            except Exception as exc:
                print(f"Error: review failed for {pr_url}: {exc}", file=sys.stderr)
                return 2
            duration_ms = int((time.perf_counter() - started) * 1000)
            report = json.loads(result.model_dump_json())
        per_pr = evaluate_pr(entry, report, duration_ms, metrics)
        print(
            f"{pr_url}: expected={per_pr['expected']} reported={per_pr['reported']} "
            f"matched={per_pr['matched']} missed={len(per_pr['missed_expected'])} "
            f"false_positives={len(per_pr['false_positives'])}"
        )

    summary = metrics.summary()
    output = {
        "summary": summary,
        "per_pr": metrics.per_pr,
        "note": (
            "Metrics are computed only from the supplied dataset. Missed bugs and false "
            "positives are listed per PR so they can be reviewed."
        ),
    }
    if args.out:
        Path(args.out).write_text(json.dumps(output, indent=2), encoding="utf-8")
        markdown_path = Path(args.out).with_suffix(".md")
        markdown_path.write_text(render_markdown(summary, metrics.per_pr), encoding="utf-8")
        print(f"Results written to {args.out} and {markdown_path}")
    else:
        print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
