# Evaluation

Mini Devin is evaluated on **public GitHub Pull Requests** with findings that a person
verified by hand. This repository ships the harness only. It does **not** ship evaluation
scores, because scores must come from real reviews; fabricated numbers would be
misleading.

## Workflow

1. Pick a public PR (small PRs with 1-10 changed files work best).
2. Review the PR yourself and write down every real bug, security issue, missing test
   and notable code-quality problem. For each one, record the file, line (or line range),
   expected severity and category.
3. Add the PR and its verified findings to a dataset file (copy
   `dataset.example.json` to `dataset.json`; `dataset.json` is not committed if you add
   it to `.gitignore`, or keep it in your own notes).
4. Run the harness:

   ```bash
   python scripts/evaluate.py --dataset evaluation/dataset.json --out evaluation/results/results.json
   ```

   To evaluate saved reports without re-running the pipeline:

   ```bash
   python scripts/evaluate.py --dataset evaluation/dataset.json --reports-dir path/to/reports/
   ```

5. Read `evaluation/results/results.md`. It lists missed expected findings and false
   positives for every PR so you can inspect them. Include false positives and missed
   bugs when you report the results.

## Dataset format

```json
{
  "schema_version": 1,
  "entries": [
    {
      "pr_url": "https://github.com/OWNER/REPO/pull/NUMBER",
      "verified_by": "name",
      "verified_at": "YYYY-MM-DD",
      "expected": [
        {
          "file_path": "path/in/repo.py",
          "line": 42,
          "end_line": 42,
          "severity": "high",
          "category": "security",
          "cwe": "CWE-89",
          "note": "why this is a real issue"
        }
      ]
    }
  ]
}
```

- `line` is the line number in the **new** version of the file (as shown in the PR's
  "Files changed" tab).
- `category` uses the app categories: `security`, `bug`, `logic_error`, `runtime_error`,
  `performance`, `error_handling`, `code_quality`, `dependency`, `missing_test`.
- `severity` is `critical`, `high`, `medium` or `low`.
- `end_line` is optional. Use it for multi-line issues.

## Matching rules

A reported finding matches an expected entry when:

- the file path is identical,
- the reported line is inside the expected line range widened by 2 lines,
- the category is compatible: security matches security; bug/logic_error/runtime_error/
  error_handling match each other; other categories must match exactly.

Matching is one-to-one and deterministic:

- Findings are taken in report order. Each finding is compared with expected entries in
  dataset order and takes the first expected entry that is still unmatched and
  compatible. A finding is matched at most once, and an expected entry is matched at
  most once.
- If one finding could match several expected entries, it matches the first unmatched
  one in dataset order. The other expected entries stay unmatched (missed) unless other
  findings match them.

## Scoring rules for repeated locations and duplicates

These rules were written before any analyzer change and apply to all runs.

- **Repeated locations are scored separately.** Findings that share a file and line
  (or overlap an expected range) are evaluated one by one. None are hidden or merged by
  the scorer.
- **Only one finding can claim an expected entry.** When two or more findings at the
  same location match the same single expected entry, only the first finding in report
  order is a true positive. Every other finding at that location counts as a false
  positive, even if it describes the same issue.
- **Extra expected entries stay missed.** When one finding matches one expected entry,
  another expected entry at the same location stays unmatched (missed) unless another
  finding matches it.
- **Duplicates are counted independently.** A finding is a duplicate when an earlier
  finding in the same report has the same `(file_path, line, category)` triple. The
  duplicate rate is duplicates / reported findings. A duplicate keeps its own match
  status: it can be a true positive (if it matches an unmatched expected entry) and is
  still counted as a duplicate.
- **False positives include duplicates.** Every reported finding that is not matched to
  an expected entry counts as a false positive, including duplicates and
  low-confidence findings.
- **A matched finding belongs to one expected entry.** Severity accuracy is computed
  only on matched pairs, using the expected severity of the matched entry.

## Dataset version

The dataset file has a top-level `version` string (for example `1.1.0`). Each run
record stores this version and a SHA-256 hash of the dataset file, so a metric can
always be traced to the exact dataset it came from.

## Metrics

| Metric | Definition |
|---|---|
| Bug detection precision | matched findings with bug categories / all reported findings with bug categories |
| Bug detection recall | matched expected bug entries / all expected bug entries |
| Security finding accuracy | precision and recall computed the same way for `security` findings |
| Overall precision / recall | matched findings / reported findings, and matched expected / expected |
| False-positive rate | reported findings that match no expected entry / all reported findings |
| Severity classification accuracy | matched findings with the expected severity / matched findings |
| Source-line reference accuracy | reported findings whose file and line exist on the new side of the PR diff / all findings |
| Duplicate finding rate | findings sharing (file, line, category) with an earlier finding / all findings |
| Missing-test detection accuracy | matched expected `missing_test` entries / expected `missing_test` entries |
| Average review processing time | mean pipeline duration in milliseconds |

Note: source-line reference accuracy is expected to be 100% because the pipeline drops
findings with invalid references; it is still measured to confirm the validation step.

## Run records and comparison

Every harness run writes a run record JSON file (by default under
`evaluation/results/runs/`). A run record contains:

- `run_id`, `created_at` (UTC date and time),
- `git_commit`, `git_branch`, `git_dirty`,
- `dataset_path`, `dataset_version`, `dataset_sha256`,
- `config` (LLM provider and model, embeddings, external tools and size limits),
- the summary metrics (including per-category precision and recall), latency, and the
  per-PR findings, false positives and missed expected findings.

Compare two run records finding by finding:

```bash
python scripts/compare_runs.py --before evaluation/results/runs/<old>.json \
  --after evaluation/results/runs/<new>.json
```

`scripts/compare_runs.py` prints metric deltas (precision, recall, false positives,
latency), added and removed findings per PR, resolved and new false positives, and
newly caught and newly missed expected findings. Use `--json` for machine-readable
output.
