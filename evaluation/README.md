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

Each expected entry can be matched once; each reported finding matches at most one
expected entry.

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
