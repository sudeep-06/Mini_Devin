\<div align="center">\
\
\# Mini Devin — AI-Powered Code Review Agent\
\
An automated GitHub Pull Request review agent for detecting bugs, security vulnerabilities, logic errors, code-quality issues, and missing tests.\
\
\</div>\
\
\<p align="center">\
\
![Python]\(https\://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)\
![FastAPI]\(https\://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)\
![Streamlit]\(https\://img.shields.io/badge/Streamlit-FF4B4B?logo=streamlit&logoColor=white)\
![SQLite]\(https\://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)\
![Ollama]\(https\://img.shields.io/badge/Ollama-Local%20LLM-black)\
![OpenRouter]\(https\://img.shields.io/badge/OpenRouter-LLM%20Provider-6366F1)\
![Docker]\(https\://img.shields.io/badge/Docker-2496ED?logo=docker&logoColor=white)\
![Tests]\(https\://img.shields.io/badge/Tests-100%2B-success)\
![Status]\(https\://img.shields.io/badge/Status-Prototype-orange)\
\
\</p>\
\
\## Measured Results\
\
Evaluation based on a hand-verified 51-PR dataset and a separate frozen held-out dataset.\
\
\| Metric | Result |\
\|---|---:|\
\| Tuning evaluation PRs | 51 |\
\| Tuning precision (initial → final) | 0.22 → 0.65 |\
\| Tuning recall | 0.6667 |\
\| Held-out precision | 0.92 |\
\| Held-out recall | 0.92 |\
\| Automated tests | 100+ |\
\| Source-line accuracy | 1.0 |\
\| Average tuning review time | 3115 ms |\
\| Average held-out review time | 3767 ms |\
\
\*\*Evaluation scope:\*\* The held-out dataset contains 22 PRs and 13 expected findings. Private repository integration has been implemented using a GitHub App, but real private PR access remains unverified; testing used mocks.\
\
\## Features\
\
\### GitHub Integration\
\- Accepts public repository and Pull Request URLs.\
\- Supports private repositories through GitHub Personal Access Tokens or GitHub Apps.\
\- Uses short-lived GitHub App installation tokens.\
\- Retrieves PR metadata, changed files, unified diffs, and source context.\
\- Does not post reviews, comments, labels, or merge requests.\
\
\### Code Analysis\
\- 20+ deterministic pattern rules.\
\- Python AST analysis for functions, classes, complexity, and duplicated bodies.\
\- Tree-sitter parsing for JavaScript, TypeScript, JSX, and TSX.\
\- Ruff, Bandit, and Gitleaks integration.\
\- Dependency and missing-test heuristics.\
\
\### LLM Review\
\- Ollama for local inference.\
\- Free OpenRouter models as an alternative.\
\- Deterministic-only execution without an LLM.\
\- Bounded and redacted diff chunks.\
\- Validation of LLM findings against actual PR changes.\
\
\### Code Ownership\
\- Reads \`CODEOWNERS\` from the PR head commit.\
\- Supports \`.github/CODEOWNERS\`, \`CODEOWNERS\`, and \`docs/CODEOWNERS\`.\
\- Applies last-matching-rule behaviour.\
\- Tags findings with matched owners and suggests reviewers.\
\- Does not request reviews or modify repositories.\
\
\### Missing Test Analysis\
\- Identifies changed functions and classes without corresponding test references.\
\- Detects code changes without test-file changes.\
\- Provides missing-test recommendations.\
\
\### Reporting\
\- Markdown and JSON exports.\
\- Severity and category classification.\
\- File paths, line numbers, code evidence, and suggested fixes.\
\- CWE identifiers when known.\
\- Security summaries, missing-test recommendations, warnings, and suggested improvements.\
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
\### Additional Capabilities\
\- SQLite review history and finding aggregation.\
\- Optional Sentence Transformers and FAISS-based duplicate grouping.\
\- Character-trigram similarity fallback.\
\- FastAPI backend and Streamlit frontend.\
\- Docker Compose deployment.\
\- Evaluation harness with run comparison and per-PR findings.\
\
\## How It Works\
\
1\. Validate the GitHub Pull Request URL.\
2\. Retrieve PR metadata and validate repository access.\
3\. Fetch changed files and unified diff patches within configured limits.\
4\. Convert patches into \`FileDiff\` objects.\
5\. Fetch bounded source context from the PR head commit.\
6\. Parse Python code using AST and JavaScript/TypeScript using Tree-sitter.\
7\. Run deterministic rules, Ruff, Bandit, Gitleaks, dependency checks, and missing-test heuristics.\
8\. Send bounded, redacted diff chunks and static hints to the configured LLM provider.\
9\. Classify findings by severity, category, and CWE when known.\
10\. Validate finding paths, line numbers, and evidence against the actual diff.\
11\. Deduplicate findings and merge their sources.\
12\. Generate Markdown and JSON reports.\
13\. Store review results in SQLite.\
\
LLM-generated findings cannot introduce arbitrary files, line numbers, or evidence. Invalid findings are discarded and counted in report warnings.\
\
\## Quick Start\
\
\### Requirements\
\
\- Python 3.10+ (3.12 recommended).\
\- \`uv\` package manager.\
\- Ollama optional.\
\- Gitleaks optional.\
\
\### Installation\
\
\`\`\`bash\
uv venv .venv --python 3.12\
uv pip install --python .venv/bin/python -r requirements-dev.txt\
\
cp .env.example .env\
\
.venv/bin/python -m app.cli health\
\`\`\`\
\
\### Optional Local LLM\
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
\### Start Dashboard\
\
\`\`\`bash\
.venv/bin/python -m app.cli ui\
\`\`\`\
\
Dashboard: \`http\://127.0.0.1:8501\`\
\
\### Start FastAPI Backend\
\
\`\`\`bash\
.venv/bin/python -m app.cli serve\
\`\`\`\
\
API documentation: \`http\://127.0.0.1:8000/docs\`\
\
Connect Streamlit to the backend:\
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
\### Run Tests and Quality Checks\
\
\`\`\`bash\
.venv/bin/ruff check .\
.venv/bin/bandit -c pyproject.toml -r app -q\
.venv/bin/pytest\
\`\`\`\
\
\### Optional Embeddings\
\
\`\`\`bash\
uv pip install --python .venv/bin/python -r requirements-embeddings.txt\
\`\`\`\
\
Enable in \`.env\`:\
\
\`\`\`env\
ENABLE_EMBEDDINGS=true\
\`\`\`\
\
The embedding model \`sentence-transformers/all-MiniLM-L6-v2\` loads lazily and downloads to the Hugging Face cache once.\
\
Measured on macOS arm64 with 8 GB RAM:\
\
\- First comparison including model loading: about 7–8 seconds.\
\- Subsequent comparisons: under 0.1 seconds per pair.\
\- Peak memory: roughly 380–570 MB, including the test runner.\
\
FAISS must be imported after Sentence Transformers (\`torch\`) on macOS arm64. \`app/embeddings.py\` handles this order.\
\
Integration tests are opt-in:\
\
\`\`\`bash\
RUN_EMBEDDING_TESTS=1 \\\
.venv/bin/pytest tests/test_embeddings_integration.py\
\`\`\`\
\
Without embedding dependencies, deterministic character-trigram similarity is used.\
\
\## Configuration\
\
All settings are environment variables or \`.env\` entries. See \`.env.example\`.\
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
The \`auto\` provider tries Ollama first, then OpenRouter if a key is configured, and finally deterministic analyzers.\
\
\### Private Repository Authentication\
\
\*\*Personal Access Token\*\*\
\
Set \`GITHUB_TOKEN\` with:\
\
\- Classic PAT: \`repo\` permission.\
\- Fine-grained token: \`Pull requests: read\` and \`Contents: read\`.\
\
\*\*GitHub App\*\*\
\
Configure:\
\
\- \`GITHUB_APP_ID\`\
\- \`GITHUB_APP_INSTALLATION_ID\`\
\- \`GITHUB_APP_PRIVATE_KEY_PATH\` or \`GITHUB_APP_PRIVATE_KEY\`\
\
The key must be PEM encoded in PKCS#1 or PKCS#8 format.\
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
Credentials are sent only to \`GITHUB_API_URL\`. The application performs PR reads and one temporary installation-token exchange. It does not create reviews, comments, labels, or merges.\
\
\*\*Private repository testing limitation:\*\* The GitHub App flow has been implemented and tested with mocks. A real private Pull Request has not yet been tested end to end.\
\
\### CODEOWNERS Routing\
\
Supported locations:\
\
\- \`.github/CODEOWNERS\`\
\- \`CODEOWNERS\`\
\- \`docs/CODEOWNERS\`\
\
The pipeline reads the file at the PR head commit. The last matching rule wins.\
\
Findings receive a \`code_owners\` list, suggested reviewers appear in reports, and Markdown reports display owners under each finding.\
\
No review requests or repository writes are performed.\
\
\## API\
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
\## Security Model\
\
\- Accepts only \`https\://github.com/\<owner>/\<repo>\` and \`/pull/\<number>\` URL formats.\
\- Rejects credentials, ports, alternative hosts, and whitespace.\
\- Never executes or clones repository code.\
\- Runs external tools on changed-file copies inside temporary directories with timeouts.\
\- Validates GitHub and finding paths against traversal attempts, absolute paths, backslashes, and NUL bytes.\
\- Bounds diff size, file count, context size, and LLM prompt size.\
\- Stores credentials as Pydantic \`SecretStr\` values.\
\- Never logs or returns GitHub tokens, GitHub App private keys, or OpenRouter API keys.\
\- Sends GitHub credentials only to the configured \`GITHUB_API_URL\`.\
\- Treats PR titles, descriptions, and diff lines as untrusted input.\
\- Wraps untrusted content in \`\<untrusted\_\*>\` markers and detects instruction-like text.\
\- Instructs the LLM to ignore instructions inside PR data.\
\- Redacts secret-like values from reports, stored diffs, evidence, and LLM prompts.\
\- Replaces detected secret-containing lines with \`[REDACTED: ...]\` before LLM calls.\
\- Validates all findings against actual changed files and new-side diff lines.\
\- Discards invalid findings and records their count in report warnings.\
\- Includes API rate limiting and GitHub, tool, and LLM timeouts.\
\- Uses minimal GitHub API permissions.\
\
Security mappings include OWASP Top 10, LLM Top 10, and CWE identifiers for known vulnerability classes. CVSS scores are not assigned because PR diffs rarely provide sufficient context for reliable scoring.\
\
\## Storage\
\
SQLite uses \`DATABASE_PATH\` and maintains two tables:\
\
\| Table | Purpose |\
\|---|---|\
\| \`reviews\` | Summary columns and complete report JSON |\
\| \`findings\` | One row per finding for aggregation |\
\
No data leaves the machine except GitHub API requests and, when configured, LLM provider requests.\
\
\## Deployment\
\
\### Docker\
\
The repository includes \`Dockerfile\`, \`.dockerignore\`, and \`docker-compose.yml\`.\
\
The Docker image:\
\
\- Uses a non-root user.\
\- Includes Ruff, Bandit, and Gitleaks.\
\- Includes a healthcheck.\
\
Build and run both services:\
\
\`\`\`bash\
cp .env.example .env\
docker compose up --build\
\`\`\`\
\
Run only the API:\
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
Compose configures:\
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
For GitHub App authentication, mount the PEM file and set \`GITHUB_APP_PRIVATE_KEY_PATH\` to its container path, for example \`/run/secrets/github_app.pem\`.\
\
\### Streamlit Community Cloud\
\
1\. Push the repository to GitHub.\
2\. Create a Streamlit Community Cloud application.\
3\. Set \`streamlit_app.py\` as the entry point.\
4\. Configure Streamlit secrets.\
\
Example:\
\
\`\`\`toml\
LLM_PROVIDER = "openrouter"\
OPENROUTER_API_KEY = "your-api-key"\
OPENROUTER_MODEL = "openrouter/free"\
\`\`\`\
\
Optionally configure \`GITHUB_TOKEN\`.\
\
When \`MINI_DEVIN_API_URL\` is unset, Streamlit executes the pipeline in-process using \`LocalBackend\`. No separate backend host is required.\
\
SQLite storage is local to the Streamlit instance. If FastAPI is hosted separately, set \`MINI_DEVIN_API_URL\` in Streamlit secrets.\
\
Ollama cannot run on Streamlit Community Cloud. Use \`LLM_PROVIDER=none\` or a free OpenRouter model.\
\
\## Evaluation\
\
Evaluation harness:\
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
Each run records the commit SHA, dataset version and hash, configuration, and full per-PR findings under \`evaluation/results/runs/\`.\
\
Use \`scripts/compare_runs.py\` to compare two runs finding by finding.\
\
See \`evaluation/README.md\` for scoring rules.\
\
\## Project Structure\
\
\`\`\`text\
app/\
├── api.py             FastAPI application\
├── cli.py             CLI: review, serve, ui, health\
├── config.py          Environment and .env settings\
├── models.py          Pydantic models\
├── github_client.py   GitHub REST client\
├── diff_parser.py     Unified diff parser and DiffIndex\
├── parsers/           Python AST, Tree-sitter JS/TS, shared units\
├── analyzers/         Static rules, Ruff, Bandit, Gitleaks, heuristics, LLM\
├── findings.py        Validation, deduplication, severity/category helpers\
├── embeddings.py      Optional Sentence Transformers + FAISS, trigram fallback\
├── report.py          Summary, improvements, Markdown/JSON export\
├── storage.py         SQLite reviews and findings\
├── pipeline.py        13-step review pipeline\
├── ui.py              Streamlit dashboard pages\
└── ui_client.py       Local and API backend adapters\
\
scripts/\
└── evaluate.py        Evaluation harness\
\
tests/                 Pytest suite (fake GitHub and fake LLM, no network)\
evaluation/             Dataset format and evaluation instructions\
\
.github/\
└── workflows/          GitHub Actions CI: Ruff, Bandit, Pytest\
\`\`\`\
\
\## Honest Limits\
\
Mini Devin is a prototype, not a replacement for human code review, security audits, or production testing.\
\
\- Tuning-dataset precision remains below the \`>= 0.80\` trust target.\
\- Held-out precision and recall of 0.92 are based on a limited frozen dataset and do not establish general performance across arbitrary repositories.\
\- Private repository access through GitHub App has been implemented, but real private PR integration remains untested end to end. Mock testing does not establish successful real-world access.\
\- Missing-test detection is name-based and heuristic. It does not execute tests or measure coverage.\
\- A missing-test finding is reported only for source-package files under \`src/\` when the PR changes no test file. Other gaps appear as recommendations.\
\- Findings below \`MIN_CONFIDENCE\` (default \`0.5\`) are dropped, except security findings.\
\- Non-Python deterministic rules are regex-based and can produce false positives, including already-escaped dynamic HTML.\
\- LLM quality depends on the selected model. Smaller models produce fewer and simpler findings.\
\- Every LLM-generated finding requires human verification.\
\- Free OpenRouter model availability and IDs can change.\
\- Embeddings are optional and disabled by default to limit memory usage, particularly on 8 GB Macs.\
\- Large PRs are processed within configured limits. Skipped files are reported as warnings rather than blocking the review.\
\- Gitleaks processes bounded chunks of up to 8 files and 150,000 bytes. Errors or timeouts in one chunk do not discard successful findings from other chunks.\
\
Mini Devin provides structured, evidence-backed review findings. Its results should be treated as developer-assistance output and verified before accepting suggested changes.
