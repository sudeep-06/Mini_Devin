\<div align="center">\
\
\# Mini Devin\
\
\### AI-Powered GitHub Pull Request Review Agent\
\
\<div align="center">\

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Agno](https://img.shields.io/badge/Agent-Agno-5B4BDB)
![OpenRouter](https://img.shields.io/badge/LLM-OpenRouter-6467F2)
![DuckDB](https://img.shields.io/badge/Query%20Engine-DuckDB-FFF000?logo=duckdb&logoColor=black)
![Streamlit](https://img.shields.io/badge/App-Streamlit-FF4B4B?logo=streamlit&logoColor=white)

[Python]\(https\://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)\
[FastAPI]\(https\://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)\
[Streamlit]\(https\://img.shields.io/badge/App-Streamlit-FF4B4B?logo=streamlit&logoColor=white)\
[Agno]\(https\://img.shields.io/badge/Agent-Agno-5B4BDB)\
[OpenRouter]\(https\://img.shields.io/badge/LLM-OpenRouter-6467F2)\
[DuckDB]\(https\://img.shields.io/badge/Database-SQLite-003B57?logo=sqlite&logoColor=white)\
[Docker]\(https\://img.shields.io/badge/Deployment-Docker-2496ED?logo=docker&logoColor=white)\
\
\</div>\
\
\</div>\
\
\## Project overview\
\
Mini Devin is an AI-powered GitHub Pull Request review agent that analyzes code changes to identify bugs, logic errors, security vulnerabilities, code-quality issues, and missing tests.\
\
It combines deterministic static analysis using Python AST, Tree-sitter, Ruff, Bandit, and Gitleaks with optional LLM-based analysis through Ollama or OpenRouter. Every finding includes a file path, line number, severity, category, explanation, code evidence, and suggested fix.\
\
The system validates model-generated findings against the actual PR diff, ensuring that reported file paths, line numbers, and evidence correspond to real code changes.\
\
\## Measured results\
\
Results from the hand-verified evaluation datasets.\
\
\| Metric | Result |\
\|---|---:|\
\| Tuning dataset | 51 PRs |\
\| Precision improvement | 0.22 → 0.65 |\
\| Tuning recall | 0.6667 |\
\| Held-out precision | 0.92 |\
\| Held-out recall | 0.92 |\
\| Automated tests | 100+ |\
\| Source-line accuracy | 1.0 |\
\| Average tuning review time | 3115 ms |\
\| Average held-out review time | 3767 ms |\
\
\*\*Evaluation notes:\*\*\
\- Held-out evaluation uses a separate frozen dataset containing 22 PRs and 13 expected findings.\
\- Tuning precision remains below the trust target of \`>= 0.80\`.\
\- Private repository authentication through GitHub App is implemented, but real private PR access has not been tested end to end. Mock testing only.\
\
\## Features\
\
\### GitHub integration\
\- Accepts public repository and Pull Request URLs.\
\- Supports private repositories through GitHub Personal Access Tokens or GitHub Apps.\
\- GitHub App authentication uses RS256 JWTs and short-lived installation tokens.\
\- Retrieves PR metadata, changed files, unified diff patches, and head-commit source context.\
\- Does not post reviews, comments, labels, or merge requests.\
\
\### Code analysis\
\- 20+ built-in deterministic pattern rules.\
\- Python AST analysis for functions, classes, complexity, and duplicated bodies.\
\- Tree-sitter parsing for JavaScript, TypeScript, JSX, and TSX.\
\- Ruff, Bandit, and Gitleaks integration.\
\- Dependency and missing-test heuristics.\
\- Severity, category, and CWE classification.\
\
\### LLM review\
\- Ollama for local inference.\
\- Free OpenRouter models as an alternative.\
\- Deterministic-only execution without an LLM.\
\- Bounded and redacted diff chunks.\
\- Static analysis hints supplied to the model.\
\- Model-generated findings validated against the actual diff.\
\
\### Missing-test analysis\
\- Identifies changed functions and classes without corresponding test references.\
\- Detects code changes without test-file changes.\
\- Generates missing-test recommendations.\
\- Uses name-based heuristics rather than executing tests or measuring coverage.\
\
\### Code owner routing\
\- Reads \`CODEOWNERS\` from the PR head commit.\
\- Supports \`.github/CODEOWNERS\`, \`CODEOWNERS\`, and \`docs/CODEOWNERS\`.\
\- Applies last-matching-rule behaviour.\
\- Associates findings with matched owners.\
\- Includes suggested reviewers in reports.\
\- Does not request reviews or modify repositories.\
\
\### Reporting\
\- Markdown and JSON report exports.\
\- Severity-based findings.\
\- Security analysis table.\
\- Missing-test recommendations.\
\- Suggested improvements and warnings.\
\- File paths, line numbers, evidence, and suggested fixes.\
\
\### Dashboard\
\- Dashboard\
\- PR Analyzer\
\- Code Changes Explorer\
\- Review Findings\
\- Security Analysis\
\- Missing Test Analysis\
\- Review Reports\
\
\## Architecture\
\
\`\`\`text\
GitHub Pull Request URL\
&#x20;         |\
&#x20;         v\
GitHub REST API (github_client.py)\
&#x20; validate repository and PR\
&#x20; retrieve metadata and changed files\
&#x20;         |\
&#x20;         v\
Unified Diff Parser (diff_parser.py)\
&#x20; parse patches into FileDiff objects\
&#x20; identify additions, deletions and context\
&#x20;         |\
&#x20;         v\
Source Context Retrieval\
&#x20; fetch head-commit source files\
&#x20; enforce size and count limits\
&#x20;         |\
&#x20;         +-------------------------------+\
&#x20;         \|                               |\
&#x20;         v                               v\
Python AST / Tree-sitter             Static Analysis\
&#x20; functions and classes                built-in rules\
&#x20; complexity and duplicates            Ruff / Bandit\
&#x20; JS / TS code units                   Gitleaks\
&#x20;         \|                            dependency checks\
&#x20;         \|                            missing-test heuristics\
&#x20;         \|                               |\
&#x20;         +---------------+---------------+\
&#x20;                         |\
&#x20;                         v\
&#x20;                  Optional LLM Review\
&#x20;                    Ollama / OpenRouter\
&#x20;                    bounded diff chunks\
&#x20;                    redacted static hints\
&#x20;                         |\
&#x20;                         v\
&#x20;                 Finding Validation\
&#x20;                   actual changed files\
&#x20;                   valid new-side lines\
&#x20;                   real diff evidence\
&#x20;                         |\
&#x20;                         v\
&#x20;                  Deduplication\
&#x20;                   merge finding sources\
&#x20;                         |\
&#x20;                         v\
&#x20;                  Report Generation\
&#x20;                   Markdown / JSON\
&#x20;                         |\
&#x20;                         v\
&#x20;                    SQLite Storage\
&#x20;                         |\
&#x20;                         v\
&#x20;                  FastAPI / Streamlit\
\`\`\`\
\
\## Technology stack\
\
\| Layer | Technology | Responsibility |\
\|---|---|---|\
\| Backend | FastAPI | REST API and review execution |\
\| Frontend | Streamlit | Dashboard and review workspace |\
\| Agent analysis | Python-based LLM integration | Optional model-assisted code review |\
\| LLM providers | Ollama / OpenRouter | Local or free-model inference |\
\| Python parsing | Python AST | Functions, classes, complexity, duplicated bodies |\
\| Multi-language parsing | Tree-sitter | JavaScript, TypeScript, JSX, TSX |\
\| Static analysis | Ruff, Bandit, Gitleaks | Code quality and security checks |\
\| Similarity | Sentence Transformers / FAISS | Optional near-duplicate grouping |\
\| Fallback similarity | Character trigrams | Deterministic similarity comparison |\
\| GitHub integration | GitHub REST API | PR metadata, diffs, repository contents |\
\| Authentication | GitHub App / Personal Access Token | Private repository access |\
\| Database | SQLite | Review history and findings |\
\| Data validation | Pydantic | Models, settings, and secret handling |\
\| Testing | Pytest | Unit and integration testing |\
\| Deployment | Docker / Docker Compose | Containerized API and dashboard |\
\
\## Screenshots\
\
\<!-- Add dashboard screenshots from docs/screenshots/ when available. -->\
\
\## Local installation\
\
Python 3.10+ is required. Python 3.12 is recommended.\
\
\`\`\`bash\
git clone https\://github.com/owner/mini-devin.git\
cd mini-devin\
\
uv venv .venv --python 3.12\
\
uv pip install --python .venv/bin/python -r requirements-dev.txt\
\
cp .env.example .env\
\
.venv/bin/python -m app.cli health\
\`\`\`\
\
\### Optional local LLM\
\
\`\`\`bash\
ollama serve\
ollama pull qwen2.5-coder:1.5b\
\`\`\`\
\
Set \`OLLAMA_MODEL\` to use another installed model.\
\
\### Optional Gitleaks\
\
\`\`\`bash\
brew install gitleaks\
\`\`\`\
\
Built-in secret detection rules work without Gitleaks.\
\
\### Run the dashboard\
\
\`\`\`bash\
.venv/bin/python -m app.cli ui\
\`\`\`\
\
Dashboard: \`http\://127.0.0.1:8501\`\
\
\### Run the FastAPI backend\
\
\`\`\`bash\
.venv/bin/python -m app.cli serve\
\`\`\`\
\
API documentation: \`http\://127.0.0.1:8000/docs\`\
\
Connect the dashboard to the backend:\
\
\`\`\`bash\
MINI_DEVIN_API_URL=http\://127.0.0.1:8000 \\\
.venv/bin/python -m app.cli ui\
\`\`\`\
\
\### Review a Pull Request\
\
\`\`\`bash\
\# Markdown report\
.venv/bin/python -m app.cli review \\\
&#x20; https\://github.com/owner/repo/pull/123 \\\
&#x20; \--format md \\\
&#x20; \--out review\.md\
\
\# JSON report without LLM\
.venv/bin/python -m app.cli review \\\
&#x20; https\://github.com/owner/repo/pull/123 \\\
&#x20; \--format json \\\
&#x20; \--no-llm\
\`\`\`\
\
\### Run checks\
\
\`\`\`bash\
.venv/bin/ruff check .\
.venv/bin/bandit -c pyproject.toml -r app -q\
.venv/bin/pytest\
\`\`\`\
\
\### Optional embeddings\
\
\`\`\`bash\
uv pip install --python .venv/bin/python -r requirements-embeddings.txt\
\`\`\`\
\
Set the following in \`.env\`:\
\
\`\`\`env\
ENABLE_EMBEDDINGS=true\
\`\`\`\
\
The model \`sentence-transformers/all-MiniLM-L6-v2\` loads lazily and downloads to the Hugging Face cache once.\
\
Measured on macOS arm64 with 8 GB RAM:\
\
\- First comparison, including model loading: about 7–8 seconds.\
\- Subsequent comparisons: under 0.1 seconds per pair.\
\- Peak memory: roughly 380–570 MB, including the test runner.\
\
FAISS must be imported after Sentence Transformers (\`torch\`) on macOS arm64. \`app/embeddings.py\` handles this import order.\
\
Integration tests are opt-in:\
\
\`\`\`bash\
RUN_EMBEDDING_TESTS=1 \\\
.venv/bin/pytest tests/test_embeddings_integration.py\
\`\`\`\
\
Without these packages, deterministic character-trigram similarity is used.\
\
\## Configuration\
\
All settings are managed through environment variables or \`.env\`. See \`.env.example\`.\
\
\| Variable | Default | Purpose |\
\|---|---|---|\
\| \`GITHUB_TOKEN\` | Unset | Optional token for higher API limits and private repositories |\
\| \`GITHUB_APP_ID\` | Unset | GitHub App ID |\
\| \`GITHUB_APP_INSTALLATION_ID\` | Unset | GitHub App installation ID |\
\| \`GITHUB_APP_PRIVATE_KEY_PATH\` | Unset | Private key PEM file path |\
\| \`GITHUB_APP_PRIVATE_KEY\` | Unset | Private key PEM text |\
\| \`LLM_PROVIDER\` | \`auto\` | \`auto\`, \`ollama\`, \`openrouter\`, or \`none\` |\
\| \`OLLAMA_BASE_URL\` | \`http\://127.0.0.1:11434\` | Local Ollama server |\
\| \`OLLAMA_MODEL\` | \`qwen2.5-coder:1.5b\` | Local model |\
\| \`OPENROUTER_API_KEY\` | Unset | OpenRouter API key |\
\| \`OPENROUTER_MODEL\` | \`openrouter/free\` | Free OpenRouter router or model ID |\
\| \`MAX_CHANGED_FILES\` | \`100\` | Maximum changed files retrieved |\
\| \`MAX_DIFF_CHARS\` | \`500000\` | Total diff character budget |\
\| \`MAX_PATCH_CHARS_PER_FILE\` | \`30000\` | Per-file patch limit |\
\| \`MAX_FETCH_FILES\` | \`40\` | Maximum source files fetched |\
\| \`MAX_CONTEXT_FILE_BYTES\` | \`200000\` | Maximum context file size |\
\| \`LLM_MAX_FILES\` | \`10\` | Maximum files sent to LLM |\
\| \`LLM_MAX_CHARS_PER_FILE\` | \`7000\` | Diff characters per LLM request |\
\| \`RUN_EXTERNAL_TOOLS\` | \`true\` | Run Ruff, Bandit, and Gitleaks when installed |\
\| \`ENABLE_EMBEDDINGS\` | \`false\` | Enable Sentence Transformers and FAISS |\
\| \`DATABASE_PATH\` | \`data/mini_devin.db\` | SQLite database path |\
\| \`RATE_LIMIT_REQUESTS\` | \`10\` | POST \`/api/reviews\` requests per window |\
\| \`RATE_LIMIT_WINDOW_SECONDS\` | \`60\` | Rate-limit window duration |\
\| \`MINI_DEVIN_API_URL\` | Unset | FastAPI backend URL; empty means local mode |\
\
The \`auto\` provider tries Ollama first, then OpenRouter if a key is configured, and finally deterministic analyzers only.\
\
\## Private repository authentication\
\
\### Personal Access Token\
\
Set \`GITHUB_TOKEN\` with either:\
\
\- Classic PAT with \`repo\` permission.\
\- Fine-grained token with \`Pull requests: read\` and \`Contents: read\`.\
\
\### GitHub App\
\
Configure:\
\
\- \`GITHUB_APP_ID\`\
\- \`GITHUB_APP_INSTALLATION_ID\`\
\- \`GITHUB_APP_PRIVATE_KEY_PATH\` or \`GITHUB_APP_PRIVATE_KEY\`\
\
The private key must be PEM encoded in PKCS#1 or PKCS#8 format.\
\
Required permissions:\
\
\- \`Pull requests: read\`\
\- \`Contents: read\`\
\- \`Metadata: read\`\
\
Install the App on the repository owner.\
\
The application generates an RS256 JWT, creates a short-lived installation token, caches it, and refreshes it on expiry or a 401 response.\
\
When both authentication methods are configured, the GitHub App takes priority over \`GITHUB_TOKEN\`.\
\
Credentials are sent only to \`GITHUB_API_URL\`. The application performs PR reads and a temporary installation-token exchange. It does not create reviews, comments, labels, or merges.\
\
\*\*Testing status:\*\* GitHub App authentication is implemented and mock-tested. Real private repository access has not yet been verified end to end.\
\
\## API reference\
\
Start the API:\
\
\`\`\`bash\
python -m app.cli serve\
\`\`\`\
\
Alternatively:\
\
\`\`\`bash\
uvicorn app.api:create_app --factory\
\`\`\`\
\
OpenAPI documentation is available at \`/docs\` and \`/openapi.json\`.\
\
\| Method | Endpoint | Description |\
\|---|---|---|\
\| GET | \`/api/health\` | Version, tool availability, LLM and embedding status |\
\| POST | \`/api/reviews\` | Submit \`{"pr_url": "..."}\` and execute review |\
\| GET | \`/api/reviews?limit=20\` | Review history summaries |\
\| GET | \`/api/reviews/{id}\` | Full report JSON |\
\| GET | \`/api/reviews/{id}/report.md\` | Markdown report download |\
\| GET | \`/api/reviews/{id}/report.json\` | JSON report download |\
\| GET | \`/api/stats\` | Aggregate counts and average duration |\
\
HTTP errors:\
\
\| Status | Description |\
\|---|---|\
\| \`400\` | Invalid URL |\
\| \`404\` | Missing PR or review |\
\| \`429\` | Rate limit or GitHub rate limit |\
\| \`422\` | Invalid request body |\
\
\## Deployment\
\
\### Docker Compose\
\
The repository includes \`Dockerfile\`, \`.dockerignore\`, and \`docker-compose.yml\`.\
\
The Docker image uses a non-root user, includes Ruff, Bandit, and Gitleaks, and has a healthcheck.\
\
\`\`\`bash\
cp .env.example .env\
\
docker compose up --build\
\`\`\`\
\
To start only the API:\
\
\`\`\`bash\
docker build -t mini-devin .\
\
docker run --rm \\\
&#x20; -p 8000:8000 \\\
&#x20; \--env-file .env \\\
&#x20; -v mini-devin-data:/app/data \\\
&#x20; mini-devin\
\`\`\`\
\
Endpoints:\
\
\- API: \`http\://127.0.0.1:8000\`\
\- Health: \`/api/health\`\
\- Documentation: \`/docs\`\
\- Dashboard: \`http\://127.0.0.1:8501\`\
\
Compose configures the dashboard with:\
\
\`\`\`env\
MINI_DEVIN_API_URL=http\://api:8000\
\`\`\`\
\
SQLite data persists in the \`mini_devin_data\` volume at \`/app/data\`.\
\
The Docker image defaults to \`LLM_PROVIDER=none\`. Values in \`.env\` override this default.\
\
For host-based Ollama:\
\
\`\`\`env\
OLLAMA_BASE_URL=http\://host.docker.internal:11434\
LLM_PROVIDER=ollama\
\`\`\`\
\
For deterministic execution:\
\
\`\`\`env\
LLM_PROVIDER=none\
\`\`\`\
\
To use a GitHub App private key with Compose, mount the PEM file and set \`GITHUB_APP_PRIVATE_KEY_PATH\` to the container path, for example \`/run/secrets/github_app.pem\`.\
\
\## Evaluation\
\
The evaluation harness is available at:\
\
\`\`\`text\
scripts/evaluate.py\
\`\`\`\
\
Dataset documentation:\
\
\`\`\`text\
evaluation/README.md\
evaluation/dataset.example.json\
\`\`\`\
\
Run an evaluation:\
\
\`\`\`bash\
python scripts/evaluate.py \\\
&#x20; \--dataset evaluation/dataset.json \\\
&#x20; \--out evaluation/results/results.json\
\`\`\`\
\
Evaluate saved reports:\
\
\`\`\`bash\
python scripts/evaluate.py \\\
&#x20; \--dataset evaluation/dataset.json \\\
&#x20; \--reports-dir saved_reports/\
\`\`\`\
\
Each run records the commit SHA, dataset version and hash, configuration, and complete per-PR findings under \`evaluation/results/runs/\`.\
\
Use \`scripts/compare_runs.py\` to compare two runs finding by finding.\
\
See \`evaluation/README.md\` for scoring rules.\
\
\## Data privacy and security\
\
\- Repository code is never cloned or executed.\
\- External tools run on copies of changed files inside temporary directories with timeouts.\
\- File paths are validated against traversal attempts, absolute paths, backslashes, and NUL bytes.\
\- Diff size, file count, context size, and LLM prompt size are bounded.\
\- GitHub tokens, GitHub App private keys, and OpenRouter API keys use Pydantic \`SecretStr\`.\
\- Credentials are never logged or returned by the API.\
\- GitHub credentials are sent only to the configured \`GITHUB_API_URL\`.\
\- PR titles, descriptions, and diff lines are treated as untrusted input.\
\- Untrusted content is wrapped in \`\<untrusted\_\*>\` markers, and instruction-like text is detected.\
\- Secret-like values are redacted from reports, stored diffs, evidence, and LLM prompts.\
\- Detected secret-containing lines are replaced with \`[REDACTED: ...]\` before LLM requests.\
\- Findings are validated against actual changed files and new-side diff lines.\
\- Invalid findings are discarded and counted in report warnings.\
\- API rate limiting and GitHub, tool, and LLM timeouts are built in.\
\- Security mappings include OWASP Top 10, LLM Top 10, and CWE identifiers.\
\- CVSS scores are not assigned because PR diffs rarely provide sufficient context for reliable scoring.\
\
\## Known limitations\
\
\- Overall tuning precision remains below the trust target of \`>= 0.80\`.\
\- Held-out precision and recall of 0.92 are based on a limited frozen dataset and do not establish general performance across arbitrary repositories.\
\- Private repository access through GitHub App has not been tested against a real private PR. Current testing is mock-based.\
\- Missing-test detection is name-based and heuristic. It does not execute tests or measure coverage.\
\- Missing-test findings are reported only for source-package files under \`src/\` when the PR changes no test file. Other gaps appear as recommendations.\
\- Findings below \`MIN_CONFIDENCE\` (default \`0.5\`) are dropped, except security findings.\
\- Non-Python deterministic rules are regex-based and can produce false positives, including already-escaped dynamic HTML.\
\- LLM review quality depends on the selected model. Smaller models produce fewer and simpler findings.\
\- Every LLM-generated finding requires human verification.\
\- Free OpenRouter model IDs and availability can change.\
\- Embeddings are optional and disabled by default to limit memory usage.\
\- Large PRs are processed within configured limits. Skipped files are reported as warnings.\
\- Gitleaks processes chunks of up to 8 files and 150,000 bytes. Errors or timeouts in one chunk do not discard successful findings from other chunks.\
\
Mini Devin is a prototype developer-assistance tool. Its findings and suggested fixes require human verification before being accepted.\
\
\## Repository structure\
\
\`\`\`text\
.\
├── app/\
│   ├── api.py             # FastAPI application\
│   ├── cli.py             # CLI: review, serve, ui, health\
│   ├── config.py          # Environment and .env settings\
│   ├── models.py          # Pydantic models\
│   ├── github_client.py   # GitHub REST API client\
│   ├── diff_parser.py     # Unified diff parser and DiffIndex\
│   ├── parsers/           # Python AST, Tree-sitter JS/TS, shared units\
│   ├── analyzers/         # Static rules, Ruff, Bandit, Gitleaks, heuristics, LLM\
│   ├── findings.py        # Validation, deduplication, severity/category helpers\
│   ├── embeddings.py      # Sentence Transformers, FAISS, trigram fallback\
│   ├── report.py          # Summary and Markdown/JSON exports\
│   ├── storage.py         # SQLite reviews and findings\
│   ├── pipeline.py        # 13-step review pipeline\
│   ├── ui.py              # Streamlit dashboard pages\
│   └── ui_client.py       # Local and API backend adapters\
├── scripts/\
│   └── evaluate.py        # Evaluation harness\
├── tests/                 # Pytest suite, fake GitHub and fake LLM\
├── evaluation/            # Dataset format and evaluation instructions\
├── .github/\
│   └── workflows/         # GitHub Actions CI: Ruff, Bandit, Pytest\
├── Dockerfile\
├── docker-compose.yml\
├── .dockerignore\
├── .env.example\
└── README.md\
\`\`\`
