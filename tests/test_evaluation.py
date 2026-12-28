"""Tests for the evaluation metric calculations (synthetic data only)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "evaluate.py"
_SPEC = importlib.util.spec_from_file_location("mini_devin_evaluate", _SCRIPT)
assert _SPEC and _SPEC.loader
evaluate = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = evaluate
_SPEC.loader.exec_module(evaluate)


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
