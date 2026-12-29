"""Tests for the evaluation metric calculations (synthetic data only)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "evaluate.py"
_SPEC = importlib.util.spec_from_file_location("mini_devin_evaluate", _SCRIPT)
assert _SPEC and _SPEC.loader
evaluate = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = evaluate
_SPEC.loader.exec_module(evaluate)

_COMPARE_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "compare_runs.py"
_COMPARE_SPEC = importlib.util.spec_from_file_location("mini_devin_compare_runs", _COMPARE_SCRIPT)
assert _COMPARE_SPEC and _COMPARE_SPEC.loader
compare_runs = importlib.util.module_from_spec(_COMPARE_SPEC)
sys.modules[_COMPARE_SPEC.name] = compare_runs
_COMPARE_SPEC.loader.exec_module(compare_runs)


def _report():
    return {
        "id": "rev-1",
        "files": [
            {
                "path": "app/a.py",
                "hunks": [
                    {
                        "lines": [
                            {"kind": "add", "new_line": 10, "content": "eval(x)"},
                            {"kind": "context", "new_line": 11, "content": "return 1"},
                        ]
                    }
                ],
            }
        ],
        "findings": [
            {
                "file_path": "app/a.py",
                "line": 10,
                "severity": "high",
                "category": "security",
                "title": "Dangerous eval",
            },
            {
                "file_path": "app/a.py",
                "line": 11,
                "severity": "medium",
                "category": "bug",
                "title": "False positive here",
            },
            {
                "file_path": "app/a.py",
                "line": 10,
                "severity": "high",
                "category": "security",
                "title": "Duplicate eval report",
            },
            {
                "file_path": "app/a.py",
                "line": 99,
                "severity": "low",
                "category": "bug",
                "title": "Line outside diff",
            },
        ],
        "stats": {"duration_ms": 1200},
    }


def test_evaluate_pr_computes_expected_metrics():
    entry = {
        "pr_url": "https://github.com/acme/demo/pull/1",
        "expected": [
            {"file_path": "app/a.py", "line": 10, "severity": "high", "category": "security"},
            {"file_path": "app/a.py", "line": 10, "severity": "high", "category": "bug"},
            {"file_path": "tests/test_a.py", "line": 1, "severity": "low", "category": "missing_test"},
        ],
    }
    metrics = evaluate.Metrics()
    per_pr = evaluate.evaluate_pr(entry, _report(), None, metrics)
    summary = metrics.summary()

    assert per_pr["expected"] == 3
    assert per_pr["reported"] == 4
    assert per_pr["matched"] == 2  # security at line 10 + bug at line 10 (matched by first expected)
    assert len(per_pr["missed_expected"]) == 1  # missing test never reported
    assert len(per_pr["false_positives"]) == 2  # wrong category at line 11 + line outside diff
    assert metrics.duplicates == 1
    assert metrics.line_ref_correct == 3  # lines 10, 11, 10 exist; line 99 does not
    assert summary["expected_findings"] == 3
    assert summary["reported_findings"] == 4
    assert summary["overall_precision"] == 0.5
    assert summary["overall_recall"] == round(2 / 3, 4)
    assert summary["false_positive_rate"] == 0.5
    assert summary["duplicate_finding_rate"] == 0.25
    assert summary["source_line_reference_accuracy"] == 0.75
    assert summary["security_finding_recall"] == 1.0
    assert summary["missing_test_detection_accuracy"] == 0.0
    assert summary["average_review_processing_time_ms"] == 1200
    md = evaluate.render_markdown(summary, metrics.per_pr)
    assert "Mini Devin Evaluation Results" in md
    assert "app/a.py" in md


def test_evaluate_pr_severity_accuracy():
    entry = {
        "pr_url": "https://github.com/acme/demo/pull/1",
        "expected": [
            {"file_path": "app/a.py", "line": 10, "severity": "high", "category": "security"},
            {"file_path": "app/a.py", "line": 11, "severity": "low", "category": "bug"},
        ],
    }
    metrics = evaluate.Metrics()
    evaluate.evaluate_pr(entry, _report(), None, metrics)
    summary = metrics.summary()
    # First matched finding has the right severity; second matched finding is high, not low.
    assert summary["severity_classification_accuracy"] == 0.5
    assert summary["bug_detection_recall"] == 1.0
    assert summary["bug_detection_precision"] == 0.5


def test_per_category_precision_and_recall():
    entry = {
        "pr_url": "https://github.com/acme/demo/pull/1",
        "expected": [
            {"file_path": "app/a.py", "line": 10, "severity": "high", "category": "security"},
            {"file_path": "app/a.py", "line": 10, "severity": "high", "category": "bug"},
            {"file_path": "tests/test_a.py", "line": 1, "severity": "low", "category": "missing_test"},
        ],
    }
    metrics = evaluate.Metrics()
    evaluate.evaluate_pr(entry, _report(), None, metrics)
    summary = metrics.summary()
    cats = summary["category_metrics"]
    assert set(cats) == {"security", "bug", "missing_test"}
    assert cats["security"] == {
        "expected": 1,
        "matched_expected": 1,
        "reported": 2,
        "true_positives": 1,
        "precision": 0.5,
        "recall": 1.0,
    }
    assert cats["bug"]["expected"] == 1
    assert cats["bug"]["matched_expected"] == 1
    assert cats["bug"]["reported"] == 2
    assert cats["bug"]["true_positives"] == 1
    assert cats["missing_test"]["recall"] == 0.0
    assert cats["missing_test"]["precision"] is None


def test_dataset_version_and_hash(tmp_path):
    path = tmp_path / "dataset.json"
    path.write_text(json.dumps({"version": "1.2.0", "entries": []}), encoding="utf-8")
    version, digest = evaluate._dataset_version(json.loads(path.read_text()), path)
    assert version == "1.2.0"
    assert digest is not None and len(digest) == 64
    assert evaluate._dataset_version({}, path)[0] == "unversioned"
    assert evaluate._settings_config(None) == {"mode": "saved_reports"}


def test_compare_runs_diff_findings_by_finding():
    finding = {
        "file_path": "app/a.py",
        "line": 10,
        "severity": "high",
        "category": "security",
        "title": "Dangerous eval",
    }
    fixed = {
        "file_path": "app/a.py",
        "line": 20,
        "severity": "low",
        "category": "code_quality",
        "title": "Complex function",
    }
    before = {
        "metadata": {"run_id": "before-run"},
        "summary": {
            "overall_precision": 0.25,
            "overall_recall": 0.5,
            "false_positives": 3,
            "average_review_processing_time_ms": 2000,
        },
        "per_pr": [
            {
                "pr_url": "https://github.com/acme/demo/pull/1",
                "expected": 1,
                "reported": 2,
                "matched": 1,
                "reported_findings": [finding, fixed],
                "missed_expected": [
                    {"file_path": "app/b.py", "line": 5, "category": "bug"}
                ],
                "false_positives": [fixed],
            }
        ],
    }
    after = {
        "metadata": {"run_id": "after-run"},
        "summary": {
            "overall_precision": 0.5,
            "overall_recall": 1.0,
            "false_positives": 1,
            "average_review_processing_time_ms": 1500,
        },
        "per_pr": [
            {
                "pr_url": "https://github.com/acme/demo/pull/1",
                "expected": 1,
                "reported": 1,
                "matched": 1,
                "reported_findings": [finding],
                "missed_expected": [],
                "false_positives": [],
            }
        ],
    }
    diff = compare_runs.compare_runs(before, after)
    assert diff["metric_deltas"]["overall_precision"] == {
        "before": 0.25,
        "after": 0.5,
        "delta": 0.25,
    }
    assert diff["metric_deltas"]["average_review_processing_time_ms"]["delta"] == -500
    per_pr = diff["per_pr_diffs"][0]
    assert per_pr["pr_url"] == "https://github.com/acme/demo/pull/1"
    assert [f["title"] for f in per_pr["removed_findings"]] == ["Complex function"]
    assert per_pr["added_findings"] == []
    assert [f["title"] for f in per_pr["resolved_false_positives"]] == ["Complex function"]
    assert per_pr["newly_caught_expected"][0]["file_path"] == "app/b.py"
    text = compare_runs.render_text(diff)
    assert "Mini Devin run comparison" in text
    assert "after-run" in text


def test_compare_runs_skips_finding_diff_for_old_records():
    old = {
        "metadata": {"run_id": "old"},
        "summary": {"overall_precision": 0.25, "false_positives": 3},
        "per_pr": [
            {
                "pr_url": "https://github.com/acme/demo/pull/1",
                "expected": 0,
                "reported": 1,
                "matched": 0,
                "false_positives": [
                    {
                        "file_path": "app/a.py",
                        "line": 10,
                        "category": "code_quality",
                        "title": "Old FP",
                    }
                ],
            }
        ],
    }
    new = {
        "metadata": {"run_id": "new"},
        "summary": {"overall_precision": 0.5, "false_positives": 1},
        "per_pr": [
            {
                "pr_url": "https://github.com/acme/demo/pull/1",
                "expected": 0,
                "reported": 1,
                "matched": 0,
                "reported_findings": [],
                "false_positives": [],
            }
        ],
    }
    diff = compare_runs.compare_runs(old, new)
    pr = diff["per_pr_diffs"][0]
    assert pr["added_findings"] == []
    assert pr["removed_findings"] == []
    assert [f["title"] for f in pr["resolved_false_positives"]] == ["Old FP"]
