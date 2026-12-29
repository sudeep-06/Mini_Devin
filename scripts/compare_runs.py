#!/usr/bin/env python3
"""Compare two Mini Devin evaluation run records finding by finding.

Each run record is written by ``scripts/evaluate.py`` and contains run metadata
(commit SHA, dataset version, config), summary metrics and per-PR findings.

Example:
    python scripts/compare_runs.py --before evaluation/results/runs/old.json \
        --after evaluation/results/runs/new.json
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

METRIC_KEYS = [
    "total_prs",
    "expected_findings",
    "reported_findings",
    "matched_findings",
    "false_positives",
    "overall_precision",
    "overall_recall",
    "false_positive_rate",
    "bug_detection_precision",
    "bug_detection_recall",
    "security_finding_precision",
    "security_finding_recall",
    "missing_test_detection_accuracy",
    "severity_classification_accuracy",
    "source_line_reference_accuracy",
    "duplicate_finding_rate",
    "average_review_processing_time_ms",
]


def load_run(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "summary" not in data:
        raise ValueError(f"Not an evaluation run record: {path}")
    return data


def finding_key(item: dict[str, Any]) -> tuple[str, int, str, str]:
    return (
        str(item.get("file_path") or ""),
        int(item.get("line") or 0),
        str(item.get("category") or ""),
        str(item.get("title") or ""),
    )


def expected_key(item: dict[str, Any]) -> tuple[str, int, str]:
    return (
        str(item.get("file_path") or ""),
        int(item.get("line") or 0),
        str(item.get("category") or ""),
    )


def _findings_of(pr: dict[str, Any]) -> list[dict[str, Any]]:
    if "reported_findings" in pr and isinstance(pr["reported_findings"], list):
        return pr["reported_findings"]
    # Older records only stored false positives. Diff what is available.
    return list(pr.get("false_positives") or [])


def _counter(items: list[dict[str, Any]], key_fn) -> Counter:
    return Counter(key_fn(item) for item in items)


def _items_from_counter(counter: Counter, items: list[dict[str, Any]], key_fn) -> list[dict[str, Any]]:
    """Return one representative item for each counted key, with its count."""
    by_key: dict[tuple, dict[str, Any]] = {}
    for item in items:
        by_key.setdefault(key_fn(item), item)
    result: list[dict[str, Any]] = []
    for key, count in counter.items():
        entry = {
            "file_path": key[0],
            "line": key[1],
            "category": key[2],
            "title": key[3] if len(key) > 3 else "",
            "count": count,
        }
        original = by_key.get(key)
        if original is not None:
            entry["severity"] = original.get("severity")
            entry["source"] = original.get("source")
        result.append(entry)
    return sorted(result, key=lambda x: (x["file_path"], x["line"], x["category"], x["title"]))


def compare_runs(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    bs = before.get("summary") or {}
    as_ = after.get("summary") or {}
    metric_deltas: dict[str, dict[str, Any]] = {}
    for key in METRIC_KEYS:
        if key in bs or key in as_:
            b = bs.get(key)
            a = as_.get(key)
            delta: float | None = None
            if isinstance(a, (int, float)) and isinstance(b, (int, float)) and not isinstance(a, bool):
                delta = round(a - b, 4)
            metric_deltas[key] = {"before": b, "after": a, "delta": delta}

    before_prs = {str(p.get("pr_url")): p for p in (before.get("per_pr") or [])}
    after_prs = {str(p.get("pr_url")): p for p in (after.get("per_pr") or [])}
    order = list(before_prs.keys()) + [u for u in after_prs if u not in before_prs]

    per_pr_diffs: list[dict[str, Any]] = []
    for url in order:
        bpr = before_prs.get(url) or {}
        apr = after_prs.get(url) or {}
        has_full_findings = (
            isinstance(bpr.get("reported_findings"), list)
            and isinstance(apr.get("reported_findings"), list)
        )
        b_findings = _findings_of(bpr)
        a_findings = _findings_of(apr)
        b_counts = _counter(b_findings, finding_key)
        a_counts = _counter(a_findings, finding_key)

        b_fp = list(bpr.get("false_positives") or [])
        a_fp = list(apr.get("false_positives") or [])
        b_fp_counts = _counter(b_fp, finding_key)
        a_fp_counts = _counter(a_fp, finding_key)

        b_missed = list(bpr.get("missed_expected") or [])
        a_missed = list(apr.get("missed_expected") or [])
        b_missed_counts = _counter(b_missed, expected_key)
        a_missed_counts = _counter(a_missed, expected_key)

        if has_full_findings:
            added_findings = a_counts - b_counts
            removed_findings = b_counts - a_counts
        else:
            # Older records stored only false positives, so all findings cannot be compared.
            added_findings = Counter()
            removed_findings = Counter()
        new_fp = a_fp_counts - b_fp_counts
        resolved_fp = b_fp_counts - a_fp_counts
        newly_missed = a_missed_counts - b_missed_counts
        newly_caught = b_missed_counts - a_missed_counts

        if not any(
            [
                added_findings,
                removed_findings,
                new_fp,
                resolved_fp,
                newly_missed,
                newly_caught,
                bpr.get("matched") != apr.get("matched"),
                bpr.get("reported") != apr.get("reported"),
            ]
        ):
            continue

        per_pr_diffs.append(
            {
                "pr_url": url,
                "before": {
                    "reported": bpr.get("reported"),
                    "matched": bpr.get("matched"),
                    "expected": bpr.get("expected"),
                },
                "after": {
                    "reported": apr.get("reported"),
                    "matched": apr.get("matched"),
                    "expected": apr.get("expected"),
                },
                "added_findings": _items_from_counter(added_findings, a_findings, finding_key),
                "removed_findings": _items_from_counter(removed_findings, b_findings, finding_key),
                "new_false_positives": _items_from_counter(new_fp, a_fp, finding_key),
                "resolved_false_positives": _items_from_counter(resolved_fp, b_fp, finding_key),
                "newly_missed_expected": [
                    {
                        "file_path": k[0],
                        "line": k[1],
                        "category": k[2],
                        "count": c,
                    }
                    for k, c in sorted(newly_missed.items())
                ],
                "newly_caught_expected": [
                    {
                        "file_path": k[0],
                        "line": k[1],
                        "category": k[2],
                        "count": c,
                    }
                    for k, c in sorted(newly_caught.items())
                ],
            }
        )

    return {
        "before": before.get("metadata") or {},
        "after": after.get("metadata") or {},
        "metric_deltas": metric_deltas,
        "per_pr_diffs": per_pr_diffs,
    }


def _fmt(value: Any) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.4f}"
    return str(value)


def render_text(diff: dict[str, Any]) -> str:
    lines = ["Mini Devin run comparison", ""]
    bm = diff.get("before") or {}
    am = diff.get("after") or {}
    lines.append(f"Before: {bm.get('run_id', 'unknown')}")
    lines.append(f"After:  {am.get('run_id', 'unknown')}")
    lines.append("")
    lines.append("| Metric | Before | After | Delta |")
    lines.append("|---|---|---|---|")
    for key, data in diff["metric_deltas"].items():
        lines.append(
            f"| {key} | {_fmt(data['before'])} | {_fmt(data['after'])} | {_fmt(data['delta'])} |"
        )
    lines.append("")
    if not diff["per_pr_diffs"]:
        lines.append("No per-PR finding changes.")
    for pr in diff["per_pr_diffs"]:
        lines.append(f"### {pr['pr_url']}")
        lines.append(
            f"- before: reported={pr['before'].get('reported')}, matched={pr['before'].get('matched')}; "
            f"after: reported={pr['after'].get('reported')}, matched={pr['after'].get('matched')}"
        )
        for field, label in [
            ("added_findings", "Added findings"),
            ("removed_findings", "Removed findings"),
            ("new_false_positives", "New false positives"),
            ("resolved_false_positives", "Resolved false positives"),
            ("newly_missed_expected", "Newly missed expected"),
            ("newly_caught_expected", "Newly caught expected"),
        ]:
            items = pr.get(field) or []
            if not items:
                continue
            lines.append(f"- {label}:")
            for item in items:
                title = f" {item.get('title')}" if item.get("title") else ""
                count = f" x{item['count']}" if item.get("count", 1) > 1 else ""
                lines.append(
                    f"  - `{item.get('file_path')}:{item.get('line')}` "
                    f"[{item.get('category')}]{title}{count}"
                )
        lines.append("")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare two Mini Devin evaluation runs.")
    parser.add_argument("--before", required=True, help="Earlier run record JSON")
    parser.add_argument("--after", required=True, help="Later run record JSON")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of text")
    parser.add_argument("--out", help="Write the comparison JSON to this path")
    args = parser.parse_args(argv)
    try:
        before = load_run(args.before)
        after = load_run(args.after)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"Error: could not read run record: {exc}", file=sys.stderr)
        return 2
    diff = compare_runs(before, after)
    if args.out:
        Path(args.out).write_text(json.dumps(diff, indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps(diff, indent=2))
    else:
        print(render_text(diff))
        if args.out:
            print(f"Comparison written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
