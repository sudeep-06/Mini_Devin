# Mini Devin - AI-Powered Code Review Agent

Mini Devin reviews GitHub Pull Requests and reports bugs, logic errors, security
vulnerabilities, code-quality issues and missing tests. Every finding has a file path,
line number, severity, category, explanation, code evidence and a suggested fix.

It uses free and open-source tools only: Python, FastAPI, Streamlit, Ollama (or free
OpenRouter models), GitHub REST API, Python AST, Tree-sitter, Ruff, Bandit, Gitleaks,
Sentence Transformers/FAISS (optional), SQLite, Pydantic and Pytest.

## Features

- **GitHub integration**: accepts public repository and PR URLs, works without a token,
  and supports private repositories with `GITHUB_TOKEN` or a GitHub App. No reviews,
  comments or labels are posted; the GitHub App flow makes one POST to create an
  installation token.
- **Code owners**: optional CODEOWNERS routing tags each finding and lists suggested
  reviewers.
- **Deployment**: local, Streamlit Community Cloud, or Docker Compose (API + dashboard).
- **Diff analysis**: parses unified diffs into hunks, additions, deletions and context lines.
- **Parsers**: Python AST for functions, classes, complexity and duplicated bodies;
  Tree-sitter for JavaScript, TypeScript, JSX and TSX units.
- **Deterministic analysis**: 20+ built-in pattern rules, Ruff, Bandit and Gitleaks.
- **LLM review (optional)**: Ollama by default, free OpenRouter models as an alternative.
  Findings from the model are validated against the real diff before they are kept.
- **Missing tests**: flags changed functions/classes that no changed or existing test file
  references, plus code changes with no test changes.
- **Reports**: Markdown and JSON export with summary, severity sections, security table,
  missing-test recommendations, suggested improvements, warnings and limits.
- **Dashboard**: Dashboard, PR Analyzer, Code Changes Explorer, Review Findings,
  Security Analysis, Missing Test Analysis and Review Reports.

## Review pipeline

1. Accept a GitHub Pull Request URL and validate its format (`app/utils.py`).
2. Fetch PR metadata (validates the repository and PR) (`app/github_client.py`).
3. Retrieve PR metadata and changed files, with size and count limits.
4. Build `FileDiff` objects from the unified diff patches (`app/diff_parser.py`).
5. Fetch head-commit source context for changed files (bounded size and count).
6. Parse changed code with Python AST and Tree-sitter (`app/parsers/`).
7. Run static rules, Ruff, Bandit, Gitleaks, dependency and missing-test heuristics
   (`app/analyzers/`).
8. Send bounded, redacted diff chunks and static hints to the LLM if a provider is
   available (`app/analyzers/llm.py`).
9. Classify every finding with severity, category and CWE (when known).
10. Validate file paths and line numbers against the actual diff; drop invalid references
    and replace model-written evidence with the real diff line (`app/findings.py`).
11. Remove duplicate findings at the same location and merge their sources.
12. Generate the report summary, improvements and Markdown/JSON exports (`app/report.py`).
13. Save the report in SQLite for the API and dashboard (`app/storage.py`).

The LLM cannot invent files, lines or evidence: any finding that does not match a file
and new-side line in the diff is dropped and counted in the report warnings.

## Quick start

Requirements: Python 3.10+ (3.12 recommended). Ollama is optional. Gitleaks is optional.

```bash
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -r requirements-dev.txt
cp .env.example .env
.venv/bin/python -m app.cli health
```

Check analyzer tools (`.venv/bin/python -m app.cli health`):

```bash
# Optional local LLM (default provider)
ollama serve
ollama pull qwen2.5-coder:1.5b   # or set OLLAMA_MODEL to any model you already have

# Optional secret scanner (built-in secret rules work without it)
brew install gitleaks
```

Run the dashboard (local in-process mode):

```bash
.venv/bin/python -m app.cli ui
# http://127.0.0.1:8501
```

Run the FastAPI backend and use it from the dashboard:

```bash
.venv/bin/python -m app.cli serve          # http://127.0.0.1:8000/docs
MINI_DEVIN_API_URL=http://127.0.0.1:8000 .venv/bin/python -m app.cli ui
```

Review a PR from the command line:

```bash
.venv/bin/python -m app.cli review https://github.com/owner/repo/pull/123 --format md --out review.md
.venv/bin/python -m app.cli review https://github.com/owner/repo/pull/123 --format json --no-llm
```

Run checks:

```bash
.venv/bin/ruff check .
.venv/bin/bandit -c pyproject.toml -r app -q
.venv/bin/pytest
```

### Optional extras

```bash
# Local embeddings + FAISS for near-duplicate grouping (CPU only)
uv pip install --python .venv/bin/python -r requirements-embeddings.txt
# then set ENABLE_EMBEDDINGS=true in .env
```

Without these packages, a deterministic character-trigram similarity is used.

Notes for the embeddings path:

- The model (`sentence-transformers/all-MiniLM-L6-v2`) loads lazily on the first
  similar-text comparison and downloads to the Hugging Face cache once.
- On a macOS arm64 machine with 8 GB RAM (measured): about 7-8 s for the first
  call including model load, under 0.1 s for later pairs, and roughly
  380-570 MB peak memory including the test runner. This is safe on 8 GB.
- Embedding-based duplicate merging only applies to findings within one line of
  each other where at least one comes from the LLM, using a 0.70 similarity
  threshold. Unrelated findings score about 0.0.
- `faiss` must be imported after `sentence_transformers` (torch) on macOS arm64;
  the reverse order segfaults. `app/embeddings.py` handles this order.
- Integration tests are opt-in:
  `RUN_EMBEDDING_TESTS=1 .venv/bin/pytest tests/test_embeddings_integration.py`

## Configuration

All settings are environment variables (or `.env`). See `.env.example`.

| Variable | Default | Purpose |
|---|---|---|
| `GITHUB_TOKEN` | unset | Optional token; raises API limits and allows private repos |
| `GITHUB_APP_ID` | unset | GitHub App ID for private repos and higher limits |
| `GITHUB_APP_INSTALLATION_ID` | unset | Installation of the GitHub App on the owner |
| `GITHUB_APP_PRIVATE_KEY_PATH` | unset | Path to the App private key PEM file |
| `GITHUB_APP_PRIVATE_KEY` | unset | App private key PEM text (instead of the path) |
| `LLM_PROVIDER` | `auto` | `auto`, `ollama`, `openrouter` or `none` |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Local Ollama server |
| `OLLAMA_MODEL` | `qwen2.5-coder:1.5b` | Small local model (8 GB RAM friendly) |
| `OPENROUTER_API_KEY` | unset | Optional key for free OpenRouter models |
| `OPENROUTER_MODEL` | `openrouter/free` | Free OpenRouter router, or any free model ID |
| `MAX_CHANGED_FILES` | `100` | Maximum files retrieved from a PR |
| `MAX_DIFF_CHARS` | `500000` | Total diff budget per review |
| `MAX_PATCH_CHARS_PER_FILE` | `30000` | Per-file patch limit |
| `MAX_FETCH_FILES` | `40` | Maximum source files fetched for context |
| `MAX_CONTEXT_FILE_BYTES` | `200000` | Maximum size of a context file |
| `LLM_MAX_FILES` | `10` | Maximum files sent to the LLM |
| `LLM_MAX_CHARS_PER_FILE` | `7000` | Diff characters per LLM request |
| `RUN_EXTERNAL_TOOLS` | `true` | Run Ruff, Bandit and Gitleaks when installed |
| `ENABLE_EMBEDDINGS` | `false` | Use Sentence Transformers + FAISS when installed |
| `DATABASE_PATH` | `data/mini_devin.db` | SQLite metadata database |
| `RATE_LIMIT_REQUESTS` | `10` | POST `/api/reviews` requests per window |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Rate-limit window |
| `MINI_DEVIN_API_URL` | unset (UI) | Use the FastAPI backend from Streamlit; empty = local mode |

`auto` tries Ollama first, then OpenRouter (if a key is set), then deterministic
analyzers only.

### Private repositories

Public PRs need no credentials. For private repositories use one of these:

- **Token**: set `GITHUB_TOKEN` (classic PAT with `repo`, or fine-grained token with
  Pull requests: read and Contents: read).
- **GitHub App**: set `GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID`, and the App private
  key with `GITHUB_APP_PRIVATE_KEY_PATH` or `GITHUB_APP_PRIVATE_KEY`. The key must be a
  PEM (PKCS#1 or PKCS#8). Give the App `Pull requests: read`, `Contents: read`, and
  `Metadata: read` permissions, then install it on the repository owner. The App
  creates a short-lived installation token with an RS256 JWT, caches it, and refreshes
  it on expiry or a 401 response. No paid service is used.

When a GitHub App is configured, it takes priority over `GITHUB_TOKEN`. Credentials
are sent only to `GITHUB_API_URL`. The client creates no review, comment, label, or
merge; it only reads PR data and fetches one temporary App installation token.

### Code owner tagging

When the repository has a CODEOWNERS file (`.github/CODEOWNERS`, `CODEOWNERS` or
`docs/CODEOWNERS`), the pipeline reads it at the PR head commit and routes findings to
the matched owners. The last matching rule wins. Each finding gets a `code_owners`
list, the report lists suggested reviewers, and the Markdown report shows the owners
under each finding. The analyzer does not request reviews or write to the repository.

## API

Start with `python -m app.cli serve` (or `uvicorn app.api:create_app --factory`).
OpenAPI docs are at `/docs` and `/openapi.json`.

| Method | Path | Description |
|---|---|---|
| GET | `/api/health` | Version, tool availability, LLM and embedding status |
| POST | `/api/reviews` | Body `{"pr_url": "..."}`; runs the pipeline and returns the report |
| GET | `/api/reviews?limit=20` | Review history summaries |
| GET | `/api/reviews/{id}` | Full report JSON |
| GET | `/api/reviews/{id}/report.md` | Markdown report download |
| GET | `/api/reviews/{id}/report.json` | JSON report download |
| GET | `/api/stats` | Aggregate counts and average duration |

Errors: `400` invalid URL, `404` missing PR or review, `429` rate limit or GitHub rate
limit, `422` invalid request body.

## Security model

- Only `https://github.com/<owner>/<repo>` and `/pull/<number>` URLs are accepted; no
  credentials, ports, other hosts or whitespace.
- Repository code is never executed and never cloned. External tools run on copies of
  changed files inside a temporary directory with a timeout.
- File paths from GitHub and from findings are checked for traversal (`..`, absolute
  paths, backslashes, NUL bytes).
- Diff size, file count, context size and LLM prompt size are bounded.
- `GITHUB_TOKEN`, the GitHub App private key, and `OPENROUTER_API_KEY` are `SecretStr`
  values; they are never logged or returned by the API. GitHub credentials are sent only
  to the configured `GITHUB_API_URL` host.
- PR titles, descriptions and diff lines are untrusted data. They are wrapped in
  `<untrusted_*>`, instruction-like text is detected and reported, and the system prompt
  tells the model to ignore instructions inside that data.
- Secret-like values are redacted from reports, stored diffs, evidence fields and LLM
  prompts. Lines with detected secrets are replaced with `[REDACTED: ...]` before any
  LLM call.
- Every finding is validated against the PR diff: file path must match a changed file,
  line must exist on the new side of a hunk, and evidence is taken from the real diff.
- Findings that fail validation are dropped; the report records how many were dropped.
- API request rate limiting, GitHub/tool/LLM timeouts and minimal API scope are built
  in. Only PR reads, changed files, file contents, and the App installation-token
  exchange are used.
- Standard mappings: OWASP Top 10 and LLM Top 10 categories, CWE identifiers for known
  vulnerability classes. CVSS scores are not assigned because the diff rarely gives
  enough information for a trustworthy score.

## Storage

SQLite (`DATABASE_PATH`) stores two tables: `reviews` (summary columns and the full
report JSON) and `findings` (one row per finding for aggregation). No data leaves the
machine except the GitHub API calls and, when configured, the LLM provider calls.

## Deployment

### Docker (API + dashboard)

A `Dockerfile`, `.dockerignore` and `docker-compose.yml` are included. The image uses a
non-root user, includes Ruff, Bandit and Gitleaks, and has a healthcheck.

```bash
cp .env.example .env   # optional: add GITHUB_TOKEN or GitHub App settings
# Option A: start both services
docker compose up --build
# Option B: start only the API
docker build -t mini-devin .
docker run --rm -p 8000:8000 --env-file .env -v mini-devin-data:/app/data mini-devin
```

- API: `http://127.0.0.1:8000` (health at `/api/health`, docs at `/docs`).
- Dashboard: `http://127.0.0.1:8501`; Compose points it at the API container with
  `MINI_DEVIN_API_URL=http://api:8000`.
- SQLite data stays in the `mini_devin_data` volume (`/app/data`).
- The Docker image sets `LLM_PROVIDER=none` as its default. Compose and
  `docker run --env-file .env` load `.env` when it exists, so a `LLM_PROVIDER` value in
  `.env` (for example `auto` from `.env.example`) replaces the image default. To use
  Ollama on the host, set `OLLAMA_BASE_URL=http://host.docker.internal:11434` and
  `LLM_PROVIDER=ollama` in `.env`, or keep `LLM_PROVIDER=none` for deterministic runs.
- To use a GitHub App key with Compose, mount the PEM file and set
  `GITHUB_APP_PRIVATE_KEY_PATH` to the container path (for example
  `/run/secrets/github_app.pem`).

### Streamlit Community Cloud

1. Push the repository to GitHub and create a Streamlit Community Cloud app with
   `streamlit_app.py` as the entry point.
2. Add secrets such as `LLM_PROVIDER`, `OPENROUTER_API_KEY`, `OPENROUTER_MODEL`
   (only free models), optionally `GITHUB_TOKEN`.
3. The dashboard runs the pipeline in-process (`LocalBackend`) when
   `MINI_DEVIN_API_URL` is not set, so no separate backend host is needed. SQLite is
   local to the Streamlit instance. If you host the FastAPI backend elsewhere, set
   `MINI_DEVIN_API_URL` in Streamlit secrets.

Ollama cannot run on Streamlit Community Cloud; use `LLM_PROVIDER=none` or a free
OpenRouter model there.

## Evaluation

The harness is in `scripts/evaluate.py`; the dataset format and metric definitions are
in `evaluation/README.md` and `evaluation/dataset.example.json`.

```bash
python scripts/evaluate.py --dataset evaluation/dataset.json --out evaluation/results/results.json
python scripts/evaluate.py --dataset evaluation/dataset.json --reports-dir saved_reports/
```

Scores below come from a real run on the hand-verified dataset. Every run record also
stores the commit SHA, dataset version and hash, config and full per-PR findings under
`evaluation/results/runs/`. Use `scripts/compare_runs.py` to compare two runs finding by
finding. See `evaluation/README.md` for the scoring rules.

Current measured results (deterministic run, `LLM_PROVIDER=none`, external tools on):

| Field | Value |
|---|---|
| Date (UTC) | 2026-12-29 |
| Git commit | `b126d5e` (uncommitted Phase 4 changes, `git_dirty=true`) |
| Run record | `20261229T123513Z-b126d5e-phase4-tuning-v4` |
| Dataset | `evaluation/dataset.json` v1.1.0, sha256 `1ff5c094...` |
| PRs / expected findings / clean PRs | 51 / 45 / 36 |
| Security PRs / security expected entries | 11 / 39 |
| Overall precision | 0.6522 |
| Overall recall | 0.6667 |
| Bug precision / recall | 0.8000 / 1.0000 |
| Security precision / recall | 0.6486 / 0.6154 |
| Missing-test precision / recall | 0.5000 / 1.0 |
| False positives / reported findings | 16 / 46 |
| Source-line accuracy | 1.0 |
| Average review time | 3115 ms |

Overall precision is still below the trust target (>= 0.80). Overall recall
(>= 0.60) and bug precision (> 0.50) are met. Phase 2 raised precision from 0.2407 to
0.6190. Phase 3 raised recall to 0.6667 and bug recall to 1.0000. Phase 4 kept the
tuning scores unchanged and added a separate held-out evaluation.

### Held-out results

The held-out set is `evaluation/heldout.json` v1.0.0 (22 PRs, 13 expected findings,
20 clean-library PRs). It is disjoint from the tuning dataset and from the two
development sets `evaluation/validation.json` and `evaluation/validation-v2.json`.
Those validation sets came from earlier Phase 4 candidate runs; their failures were
used only for general analyzer fixes. The frozen held-out set was labeled before its
scoring run and did not drive rule changes.

| Field | Value |
|---|---|
| Date (UTC) | 2026-12-29 |
| Git commit | `b126d5e` (Phase 4 changes, `git_dirty=true`) |
| Run record | `20261229T123213Z-b126d5e-heldout-v1.0.0-final` |
| Dataset | `evaluation/heldout.json` v1.0.0 |
| PRs / expected findings / clean PRs | 22 / 13 / 20 |
| Security expected entries | 9 |
| Overall precision | 0.9231 |
| Overall recall | 0.9231 |
| Security precision / recall | 1.0000 / 0.8889 |
| Bug precision / recall | 1.0000 / 1.0000 |
| False positives / reported findings | 1 / 13 |
| Source-line accuracy | 1.0 |
| Average review time | 3767 ms |

The one missed expected finding is `pickle.loads` inside a test file; the analyzer
intentionally skips deserialization rules in tests. The one false positive is an
unused-import line from the same grouped label. Held-out precision meets the Phase 4
target (>= 0.60).

### Large PRs and Gitleaks chunking

- Large PRs are processed in bounded pieces: up to 100 changed files, 500,000 diff
  characters, 40 fetched files for context, 200,000 context bytes per file, and 30,000
  patch characters per file. Files skipped by a cap are reported as warnings; the
  review still completes.
- Gitleaks runs on bounded chunks of at most 8 files and 150,000 bytes per chunk, then
  findings are de-duplicated. A chunk that times out or errors sets a visible note,
  and findings from the other chunks are kept.

## Project structure

```
app/
  api.py             FastAPI app
  cli.py             CLI (review, serve, ui, health)
  config.py          Settings (env / .env)
  models.py          Pydantic models
  github_client.py   GitHub REST client
  diff_parser.py     Unified diff parser and DiffIndex
  parsers/           Python AST analyzer, Tree-sitter JS/TS parser, shared units
  analyzers/         Static rules, Ruff/Bandit/Gitleaks runners, heuristics, LLM
  findings.py        Validation, deduplication, severity/category helpers
  embeddings.py      Optional Sentence Transformers + FAISS, trigram fallback
  report.py          Summary, improvements, Markdown/JSON export
  storage.py         SQLite reviews and findings
  pipeline.py        13-step review pipeline
  ui.py              Streamlit pages
  ui_client.py       Local and API backend adapters
scripts/evaluate.py  Evaluation harness
tests/               Pytest suite (fake GitHub + fake LLM, no network)
evaluation/          Dataset format and instructions
.github/workflows/   GitHub Actions CI (Ruff, Bandit, Pytest)
```

## Known limitations

- Missing-test detection is name-based and heuristic; it does not run tests or measure
  coverage. It reports a finding only for source-package files under `src/` when the PR
  changes no test file. Other gaps appear as recommendations. Findings below
  `MIN_CONFIDENCE` (default 0.5) are dropped, except security findings.
- Deterministic pattern rules are language-aware but regex-based for non-Python code;
  they can report false positives (for example dynamic HTML that is already escaped).
- LLM review quality depends on the local model. Small models give fewer, simpler
  findings; every LLM finding needs human review.
- Free OpenRouter model IDs change over time. The default `openrouter/free` routes to a
  free model; set `OPENROUTER_MODEL` to a specific free model if you prefer one.
- Embeddings are optional and disabled by default to keep memory use low on 8 GB Macs.
