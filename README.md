<div align="center">

# Mini Devin

### AI-Powered GitHub Pull Request Code Review Agent.

<div align="center">

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)
![Streamlit](https://img.shields.io/badge/App-Streamlit-FF4B4B?logo=streamlit&logoColor=white)
![Ollama](https://img.shields.io/badge/LLM-Ollama-black)
![OpenRouter](https://img.shields.io/badge/LLM-OpenRouter-6467F2)
![Tree-sitter](https://img.shields.io/badge/Parser-Tree--sitter-8A5CF6)
![SQLite](https://img.shields.io/badge/Database-SQLite-003B57?logo=sqlite&logoColor=white)
![Docker](https://img.shields.io/badge/Deployment-Docker-2496ED?logo=docker&logoColor=white)
![Pytest](https://img.shields.io/badge/Tests-100%2B-0A9EDC?logo=pytest&logoColor=white)

</div>

</div>

## Project overview

Mini Devin is an automated GitHub Pull Request review system that detects bugs, logic errors, security vulnerabilities, code-quality issues, and missing tests.

It combines **Python AST**, **Tree-sitter**, **Ruff**, **Bandit**, and **Gitleaks** for deterministic analysis with optional LLM-based reviews through **Ollama** or **OpenRouter**. Findings include file paths, line numbers, severity, category, explanation, code evidence, and suggested fixes.

Every model-generated finding is validated against the actual PR diff. Invalid file references, line numbers, and evidence are discarded rather than included in the final report.

## Measured results

Results from the hand-verified evaluation datasets.

| Metric | Result |
|---|---:|
| Tuning dataset | 51 PRs |
| Precision improvement | 0.22 → 0.65 |
| Tuning recall | 0.6667 |
| Held-out precision | 0.92 |
| Held-out recall | 0.92 |
| Automated tests | 100+ |
| Source-line accuracy | 1.0 |
| Average tuning review time | 3115 ms |
| Average held-out review time | 3767 ms |

The held-out evaluation uses a separate frozen dataset containing 22 PRs and 13 expected findings. Tuning precision remains below the trust target of `>= 0.80`.

Private repository authentication through GitHub App is implemented, but real private PR access remains untested. Current testing uses mocks only.

## Features

### GitHub integration
- Accepts public GitHub repository and Pull Request URLs.
- Supports private repositories through Personal Access Tokens and GitHub Apps.
- GitHub App authentication uses RS256 JWTs and short-lived installation tokens.
- Retrieves PR metadata, changed files, unified diffs, and source context.
- Does not post reviews, comments, labels, or merge requests.

### Code analysis
- 20+ built-in deterministic pattern rules.
- Python AST analysis for functions, classes, complexity, and duplicated bodies.
- Tree-sitter parsing for JavaScript, TypeScript, JSX, and TSX.
- Ruff, Bandit, and Gitleaks integration.
- Dependency and missing-test heuristics.
- Severity, category, and CWE classification.

### LLM-powered review
- Ollama for local inference.
- Free OpenRouter models as an alternative.
- Deterministic-only execution without an LLM.
- Bounded and redacted diff chunks.
- Static analysis hints supplied to the model.
- Validation of model-generated findings against the actual PR diff.

### Code ownership and missing tests
- Reads `CODEOWNERS` from the PR head commit.
- Supports `.github/CODEOWNERS`, `CODEOWNERS`, and `docs/CODEOWNERS`.
- Applies last-matching-rule behaviour.
- Associates findings with matched owners and suggests reviewers.
- Identifies changed functions and classes without corresponding test references.
- Detects code changes without test-file changes.
- Generates missing-test recommendations.

### Reports and dashboard
- Markdown and JSON report exports.
- Severity-based findings and security analysis.
- Missing-test recommendations and suggested improvements.
- Review history and finding aggregation using SQLite.
- Dashboard, PR Analyzer, Code Changes Explorer, Review Findings, Security Analysis, Missing Test Analysis, and Review Reports.

## Architecture

```text
GitHub Pull Request URL
          |
          v
GitHub REST API (github_client.py)
  validate repository and PR
  retrieve metadata and changed files
          |
          v
Unified Diff Parser (diff_parser.py)
  parse patches into FileDiff objects
  identify additions, deletions and context
          |
          v
Source Context Retrieval
  fetch head-commit source files
  enforce size and count limits
          |
          +-------------------------------+
          |                               |
          v                               v
Python AST / Tree-sitter             Static Analysis
  functions and classes                built-in rules
  complexity and duplicates            Ruff / Bandit
  JS / TS code units                   Gitleaks
          |                            dependency checks
          |                            missing-test heuristics
          +---------------+---------------+
                          |
                          v
                   Optional LLM Review
                     Ollama / OpenRouter
                     bounded diff chunks
                     redacted static hints
                          |
                          v
                   Finding Validation
                    actual changed files
                    valid new-side lines
                    real diff evidence
                          |
                          v
                     Deduplication
                          |
                          v
                   Report Generation
                    Markdown / JSON
                          |
                          v
                     SQLite Storage
                          |
                          v
                    FastAPI / Streamlit
```

## Technology stack

| Layer | Technology | Responsibility |
|---|---|---|
| Backend | FastAPI | REST API and review execution |
| Frontend | Streamlit | Dashboard and review workspace |
| LLM providers | Ollama / OpenRouter | Local or free-model inference |
| Python parser | Python AST | Functions, classes, complexity, duplication |
| Multi-language parser | Tree-sitter | JavaScript, TypeScript, JSX, TSX |
| Static analysis | Ruff, Bandit, Gitleaks | Code quality and security checks |
| Similarity | Sentence Transformers / FAISS | Optional duplicate finding grouping |
| Fallback similarity | Character trigrams | Deterministic similarity comparison |
| GitHub integration | GitHub REST API | PR metadata, diffs, repository contents |
| Authentication | GitHub App / Personal Access Token | Private repository access |
| Database | SQLite | Review history and findings |
| Validation | Pydantic | Models, settings, and secret handling |
| Testing | Pytest | Automated testing |
| Deployment | Docker / Docker Compose | Containerized API and dashboard |

## Screenshots

<!-- Add actual dashboard screenshots from docs/screenshots/ when available. -->

## Local installation

Python 3.10+ is required. Python 3.12 is recommended.

```bash
git clone https://github.com/sudeep-06/mini-devin.git
cd mini-devin

uv venv .venv --python 3.12

uv pip install --python .venv/bin/python -r requirements-dev.txt

cp .env.example .env

.venv/bin/python -m app.cli health
```

### Optional local LLM

```bash
ollama serve
ollama pull qwen2.5-coder:1.5b
```

Set `OLLAMA_MODEL` to use another installed model.

### Optional Gitleaks

```bash
brew install gitleaks
```

Built-in secret detection rules work without Gitleaks.

### Run the dashboard

```bash
.venv/bin/python -m app.cli ui
```

Dashboard: `http://127.0.0.1:8501`

### Run the FastAPI backend

```bash
.venv/bin/python -m app.cli serve
```

API documentation: `http://127.0.0.1:8000/docs`

To connect the dashboard to the backend:

```bash
MINI_DEVIN_API_URL=http://127.0.0.1:8000 \
.venv/bin/python -m app.cli ui
```

### Review a Pull Request

```bash
# Markdown report
.venv/bin/python -m app.cli review \
  https://github.com/owner/repo/pull/123 \
  --format md \
  --out review.md

# JSON report without LLM
.venv/bin/python -m app.cli review \
  https://github.com/owner/repo/pull/123 \
  --format json \
  --no-llm
```

### Run checks

```bash
.venv/bin/ruff check .
.venv/bin/bandit -c pyproject.toml -r app -q
.venv/bin/pytest
```

### Optional embeddings

```bash
uv pip install --python .venv/bin/python -r requirements-embeddings.txt
```

Set `ENABLE_EMBEDDINGS=true` in `.env`.

The model `sentence-transformers/all-MiniLM-L6-v2` loads lazily and downloads to the Hugging Face cache once. Without embedding dependencies, deterministic character-trigram similarity is used.

Measured on macOS arm64 with 8 GB RAM:

- First comparison, including model loading: about 7–8 seconds.
- Subsequent comparisons: under 0.1 seconds per pair.
- Peak memory: roughly 380–570 MB, including the test runner.

FAISS must be imported after Sentence Transformers (`torch`) on macOS arm64. `app/embeddings.py` handles this order.

Integration tests are opt-in:

```bash
RUN_EMBEDDING_TESTS=1 \
.venv/bin/pytest tests/test_embeddings_integration.py
```

## Configuration

All settings are managed through environment variables or `.env`. See `.env.example`.

| Variable | Default | Purpose |
|---|---|---|
| `GITHUB_TOKEN` | Unset | Optional token for higher API limits and private repositories |
| `GITHUB_APP_ID` | Unset | GitHub App ID |
| `GITHUB_APP_INSTALLATION_ID` | Unset | GitHub App installation ID |
| `GITHUB_APP_PRIVATE_KEY_PATH` | Unset | Private key PEM file path |
| `GITHUB_APP_PRIVATE_KEY` | Unset | Private key PEM text |
| `LLM_PROVIDER` | `auto` | `auto`, `ollama`, `openrouter`, or `none` |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Local Ollama server |
| `OLLAMA_MODEL` | `qwen2.5-coder:1.5b` | Local model |
| `OPENROUTER_API_KEY` | Unset | OpenRouter API key |
| `OPENROUTER_MODEL` | `openrouter/free` | Free OpenRouter router or model ID |
| `MAX_CHANGED_FILES` | `100` | Maximum changed files retrieved |
| `MAX_DIFF_CHARS` | `500000` | Total diff character budget |
| `MAX_PATCH_CHARS_PER_FILE` | `30000` | Per-file patch limit |
| `MAX_FETCH_FILES` | `40` | Maximum source files fetched |
| `MAX_CONTEXT_FILE_BYTES` | `200000` | Maximum context file size |
| `LLM_MAX_FILES` | `10` | Maximum files sent to LLM |
| `LLM_MAX_CHARS_PER_FILE` | `7000` | Diff characters per LLM request |
| `RUN_EXTERNAL_TOOLS` | `true` | Run Ruff, Bandit, and Gitleaks when installed |
| `ENABLE_EMBEDDINGS` | `false` | Enable Sentence Transformers and FAISS |
| `DATABASE_PATH` | `data/mini_devin.db` | SQLite database path |
| `RATE_LIMIT_REQUESTS` | `10` | POST `/api/reviews` requests per window |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Rate-limit window duration |
| `MINI_DEVIN_API_URL` | Unset | FastAPI backend URL; empty means local mode |

The `auto` provider tries Ollama first, then OpenRouter if a key is configured, and finally deterministic analyzers only.

## Deploy with Docker

The repository includes `Dockerfile`, `.dockerignore`, and `docker-compose.yml`.

The Docker image uses a non-root user, includes Ruff, Bandit, and Gitleaks, and has a healthcheck.

```bash
cp .env.example .env
docker compose up --build
```

To run only the API:

```bash
docker build -t mini-devin .

docker run --rm \
  -p 8000:8000 \
  --env-file .env \
  -v mini-devin-data:/app/data \
  mini-devin
```

- API: `http://127.0.0.1:8000`
- Dashboard: `http://127.0.0.1:8501`
- API documentation: `http://127.0.0.1:8000/docs`

Compose configures the dashboard to use `MINI_DEVIN_API_URL=http://api:8000`. SQLite data persists in the `mini_devin_data` volume at `/app/data`.

The Docker image defaults to `LLM_PROVIDER=none`. Environment values in `.env` override this default.

For host-based Ollama:

```env
OLLAMA_BASE_URL=http://host.docker.internal:11434
LLM_PROVIDER=ollama
```

For deterministic execution:

```env
LLM_PROVIDER=none
```

For GitHub App authentication, mount the PEM file and configure `GITHUB_APP_PRIVATE_KEY_PATH` to its container path, such as `/run/secrets/github_app.pem`.

## Evaluation

The evaluation harness is available at `scripts/evaluate.py`. Dataset format and metric definitions are documented in `evaluation/README.md` and `evaluation/dataset.example.json`.

Run an evaluation:

```bash
python scripts/evaluate.py \
  --dataset evaluation/dataset.json \
  --out evaluation/results/results.json
```

Evaluate saved reports:

```bash
python scripts/evaluate.py \
  --dataset evaluation/dataset.json \
  --reports-dir saved_reports/
```

Each run records the commit SHA, dataset version and hash, configuration, and full per-PR findings under `evaluation/results/runs/`.

Use `scripts/compare_runs.py` to compare two runs finding by finding.

### Large PR handling

PR processing is bounded by:

| Limit | Value |
|---|---:|
| Changed files | 100 |
| Total diff characters | 500,000 |
| Source files fetched | 40 |
| Context file size | 200,000 bytes |
| Patch characters per file | 30,000 |

Files skipped because of these limits are reported as warnings. The review still completes.

Gitleaks processes chunks of up to 8 files and 150,000 bytes. Findings are deduplicated after processing. A chunk timeout or error produces a visible note without discarding findings from other chunks.

## Data privacy and security

- Repository code is never cloned or executed.
- External tools run on copies of changed files inside temporary directories with timeouts.
- File paths are validated against traversal attempts, absolute paths, backslashes, and NUL bytes.
- Diff size, file count, context size, and LLM prompt size are bounded.
- GitHub tokens, GitHub App private keys, and OpenRouter API keys use Pydantic `SecretStr`.
- Credentials are never logged or returned by the API.
- GitHub credentials are sent only to the configured `GITHUB_API_URL`.
- PR titles, descriptions, and diff lines are treated as untrusted input.
- Untrusted content is wrapped in `<untrusted_*>` markers, and instruction-like text is detected.
- Secret-like values are redacted from reports, stored diffs, evidence, and LLM prompts.
- Detected secret-containing lines are replaced with `[REDACTED: ...]` before LLM requests.
- Every finding is validated against actual changed files and new-side diff lines.
- Invalid findings are discarded and counted in report warnings.
- API rate limiting and GitHub, tool, and LLM timeouts are built in.
- Security mappings include OWASP Top 10, LLM Top 10, and CWE identifiers.
- CVSS scores are not assigned because PR diffs rarely provide sufficient context for reliable scoring.

## Free-tier and prototype limitations

- Overall tuning precision remains below the trust target of `>= 0.80`.
- Held-out precision and recall of 0.92 are based on a limited frozen dataset and do not establish general performance across arbitrary repositories.
- Private repository access through GitHub App has not been tested against a real private PR. Current testing is mock-based.
- Missing-test detection is name-based and heuristic. It does not execute tests or measure coverage.
- Missing-test findings are reported only for source-package files under `src/` when the PR changes no test file. Other gaps appear as recommendations.
- Findings below `MIN_CONFIDENCE` (default `0.5`) are dropped, except security findings.
- Non-Python deterministic rules are regex-based and can produce false positives, including already-escaped dynamic HTML.
- LLM review quality depends on the selected model. Smaller models produce fewer and simpler findings.
- Every LLM-generated finding requires human verification.
- Free OpenRouter model IDs and availability can change.
- Embeddings are optional and disabled by default to limit memory usage.
- Large PRs are processed within configured limits. Skipped files are reported as warnings.
- Gitleaks errors or timeouts in one chunk do not discard successful findings from other chunks.

## Repository structure

```text
.
├── app/
│   ├── api.py             # FastAPI application
│   ├── cli.py             # CLI: review, serve, ui, health
│   ├── config.py          # Environment and .env settings
│   ├── models.py          # Pydantic models
│   ├── github_client.py   # GitHub REST API client
│   ├── diff_parser.py     # Unified diff parser and DiffIndex
│   ├── parsers/           # Python AST, Tree-sitter JS/TS, shared units
│   ├── analyzers/         # Static rules, Ruff, Bandit, Gitleaks, heuristics, LLM
│   ├── findings.py        # Validation, deduplication, severity/category helpers
│   ├── embeddings.py      # Sentence Transformers, FAISS, trigram fallback
│   ├── report.py          # Summary and Markdown/JSON exports
│   ├── storage.py         # SQLite reviews and findings
│   ├── pipeline.py        # 13-step review pipeline
│   ├── ui.py              # Streamlit dashboard pages
│   └── ui_client.py       # Local and API backend adapters
├── scripts/
│   └── evaluate.py        # Evaluation harness
├── tests/                 # Pytest suite, fake GitHub and fake LLM
├── evaluation/            # Dataset format and evaluation instructions
├── .github/
│   └── workflows/         # GitHub Actions CI: Ruff, Bandit, Pytest
├── Dockerfile
├── docker-compose.yml
├── .dockerignore
├── .env.example
└── README.md
```
