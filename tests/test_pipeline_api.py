"""End-to-end pipeline and FastAPI tests with fake GitHub and fake LLM."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app.analyzers.llm import NullProvider
from app.api import create_app
from app.config import Settings
from app.github_client import GitHubError
from app.pipeline import ReviewPipeline
from app.report import generate_json, generate_markdown
from app.storage import Storage
from app.ui_client import BackendError, LocalBackend
from app.utils import InvalidInputError
from tests.conftest import (
    HEAD_SHA,
    FakeGitHub,
    FakeLLMProvider,
    llm_payload,
)


def _assert_report_invariants(report, sample_repo):
    index_paths = {f["filename"] for f in sample_repo.files}
    assert report.findings
    for finding in report.findings:
        assert finding.file_path in index_paths
        assert finding.line >= 1
        assert finding.evidence or finding.category.value == "missing_test"
        assert finding.id
        assert finding.sources
        assert "hunter2secret" not in finding.evidence
        assert "hunter2secret" not in finding.explanation
        assert "hunter2secret" not in finding.suggestion
        assert finding.file_path not in {"evil.py", "../secrets.txt"}
        assert finding.line != 9999


def test_pipeline_tags_code_owners_and_reviewers(pipeline, fake_github, sample_repo):
    fake_github.contents[".github/CODEOWNERS"] = (
        "* @acme/core\n"
        "/app/users.py @alice @acme/security\n"
        "/web/*.js @acme/web\n"
    )
    report = pipeline.run(sample_repo.pr_url)
    assert report.tools["codeowners"] == "loaded (.github/CODEOWNERS)"
    assert set(report.suggested_reviewers) == {
        "@acme/core", "@alice", "@acme/security", "@acme/web"
    }
    user_finding = next(f for f in report.findings if f.file_path == "app/users.py")
    assert user_finding.code_owners == ["@alice", "@acme/security"]
    js_finding = next(f for f in report.findings if f.file_path == "web/app.js")
    assert js_finding.code_owners == ["@acme/web"]
    markdown = generate_markdown(report)
    assert "**Code owners:** @alice, @acme/security" in markdown
    assert "## Code Owner Reviewers" in markdown


def test_pipeline_end_to_end_with_fake_llm(pipeline, sample_repo):
    report = pipeline.run(sample_repo.pr_url)

    rules = {f.rule_id for f in report.findings}
    assert "sql-injection" in rules
    assert "hardcoded-credential" in rules
    assert "bare-except" in rules
    assert "mutable-default" in rules
    assert "code-injection" in rules
    assert "duplicate-code" in rules
    assert "xss-innerhtml" in rules
    assert "sql-injection-js" in rules
    assert "unpinned-dependency" in rules
    # The sample PR changes a test file, so missing-test findings are suppressed.
    assert "missing-test" not in rules

    _assert_report_invariants(report, sample_repo)

    # PR metadata
    assert report.pr.owner == "acme" and report.pr.repo == "demo" and report.pr.number == 42
    assert report.pr.head_sha == HEAD_SHA
    assert report.overall_risk == "critical" or report.overall_risk == "high"
    assert set(report.counts) == {"critical", "high", "medium", "low"}
    assert sum(report.counts.values()) == len(report.findings)

    # LLM findings merged with deterministic ones where they overlap
    mutable = next(f for f in report.findings if f.rule_id == "mutable-default")
    assert "ast" in mutable.sources and "llm" in mutable.sources
    sql = next(f for f in report.findings if f.rule_id == "sql-injection")
    assert "llm" in sql.sources
    # LLM evidence was replaced by the real diff line
    assert sql.evidence == 'cur.execute(f"SELECT * FROM users WHERE name = \'{username}\'")'

    # Secret is redacted everywhere in the report
    dumped = report.model_dump_json()
    assert "hunter2secret" not in dumped
    secret_finding = next(f for f in report.findings if f.rule_id == "hardcoded-credential")
    assert "[REDACTED]" in secret_finding.evidence
    assert secret_finding.contains_secret

    # Prompt injection detected and invalid LLM references dropped
    assert any("Instruction-like text" in w for w in report.warnings)
    assert any("Dropped" in w and "LLM" in w for w in report.warnings)
    assert report.llm.used and report.llm.provider == "fake" and report.llm.model == "fake-model"
    assert report.stats.dropped_invalid >= 3
    assert report.stats.merged_duplicates >= 1
    assert report.stats.raw_findings > len(report.findings)

    # Fake LLM never saw the secret value and saw untrusted content wrapped in tags
    llm = pipeline._llm_provider
    assert llm.prompts
    for prompt in llm.prompts:
        assert "hunter2secret" not in prompt["user"]
        assert "<untrusted_diff" in prompt["user"]
        assert "untrusted data" in prompt["system"]

    # Missing-test notes exist for changed source files
    notes = {n.file_path: n for n in report.missing_test_recommendations}
    assert "app/users.py" in notes
    assert "load_config" in notes["app/users.py"].symbols
    assert "tests/test_users.py" not in notes

    # Tools / warnings metadata
    assert report.tools["embeddings"] == "trigram-jaccard (embeddings disabled)"
    assert pipeline.storage.get_report(report.id) is not None


def test_pipeline_drops_findings_below_confidence_threshold(settings, fake_github, sample_repo):
    strict = settings.model_copy(update={"min_confidence": 0.6})
    llm = FakeLLMProvider(default=llm_payload(sample_repo))
    pipe = ReviewPipeline(settings=strict, github=fake_github, llm_provider=llm, storage=None)
    report = pipe.run(sample_repo.pr_url)
    assert report.findings
    non_security = [f for f in report.findings if f.category.value != "security"]
    assert non_security
    assert all(f.confidence >= 0.6 for f in non_security)
    assert any("confidence threshold" in w for w in report.warnings)


def test_pipeline_without_llm_provider(settings, fake_github, sample_repo):
    pipe = ReviewPipeline(settings=settings, github=fake_github, llm_provider=None)
    report = pipe.run(sample_repo.pr_url)
    assert report.llm.provider == "none"
    assert report.llm.used is False
    assert "disabled" in report.llm.note.lower()
    assert "LLM review was not used" in report.summary
    assert report.findings  # deterministic analyzers still work


def test_pipeline_runs_external_tools(settings, fake_github, sample_repo):
    tool_settings = settings.model_copy(update={"run_external_tools": True})
    pipe = ReviewPipeline(
        settings=tool_settings, github=fake_github, llm_provider=NullProvider()
    )
    report = pipe.run(sample_repo.pr_url)
    sources = {s for f in report.findings for s in f.sources}
    # Ruff and Bandit are installed in the dev/test environment.
    assert report.tools.get("ruff") in {"ok", "not_installed"}
    assert report.tools.get("bandit") in {"ok", "not_installed"}
    assert report.tools.get("gitleaks") in {"ok", "not_installed", "error"}
    if report.tools.get("ruff") == "ok":
        assert "ruff" in sources
        ruff_finding = next(f for f in report.findings if "ruff" in f.sources)
        assert ruff_finding.file_path == "app/users.py"
    if report.tools.get("bandit") == "ok":
        assert "bandit" in sources
    # Every tool finding still points to a real diff line
    for finding in report.findings:
        if finding.source.value in {"ruff", "bandit", "gitleaks"}:
            assert finding.file_path in {f["filename"] for f in sample_repo.files}


def test_pipeline_large_pr_file_cap_warns_and_continues(settings, fake_github, sample_repo):
    capped = settings.model_copy(update={"max_changed_files": 2})
    github = FakeGitHub(sample_repo.pr_raw, sample_repo.files, sample_repo.contents)
    pipe = ReviewPipeline(
        settings=capped, github=github, llm_provider=NullProvider(), storage=None
    )
    report = pipe.run(sample_repo.pr_url)
    assert len(report.files) == 2
    assert any("more than 2 changed files" in w for w in report.warnings)
    assert report.findings


def test_storage_roundtrip_and_stats(settings, fake_github, sample_repo):
    pipe = ReviewPipeline(settings=settings, github=fake_github, llm_provider=NullProvider())
    report = pipe.run(sample_repo.pr_url)
    storage = Storage(settings.database_path)
    stored = storage.get_report(report.id)
    assert stored is not None
    assert stored.id == report.id
    assert len(stored.findings) == len(report.findings)
    summaries = storage.list_reviews()
    assert summaries and summaries[0].id == report.id
    assert summaries[0].pr_url == sample_repo.pr_url
    stats = storage.stats()
    assert stats["total_reviews"] == 1
    assert stats["total_findings"] == len(report.findings)
    assert stats["by_severity"] == report.counts
    assert storage.get_report("missing") is None


def test_report_markdown_and_json_exports(settings, fake_github, sample_repo):
    pipe = ReviewPipeline(settings=settings, github=fake_github, llm_provider=NullProvider())
    report = pipe.run(sample_repo.pr_url)
    md = generate_markdown(report)
    for heading in (
        "# Mini Devin Code Review Report",
        "## Overall Summary",
        "## Critical Findings",
        "## High Findings",
        "## Medium Findings",
        "## Low Findings",
        "## Security Findings",
        "## Missing Test Recommendations",
        "## Suggested Improvements",
        "## Analyzers and Limits",
    ):
        assert heading in md
    assert "hunter2secret" not in md
    assert "app/users.py:" in md
    data = json.loads(generate_json(report))
    assert data["id"] == report.id
    assert data["pr"]["number"] == 42
    assert "findings" in data and "counts" in data


def test_pipeline_rejects_repository_url_and_short_circuits(settings, fake_github):
    pipe = ReviewPipeline(settings=settings, github=fake_github, llm_provider=NullProvider())
    with pytest.raises(InvalidInputError):
        pipe.run("https://github.com/acme/demo")


class _NotFoundGitHub(FakeGitHub):
    def get_pull(self, owner, repo, number):
        raise GitHubError("GitHub resource not found.", 404)


def _api_client(settings, fake_github, sample_repo, llm=None):
    pipe = ReviewPipeline(
        settings=settings,
        github=fake_github,
        llm_provider=llm or NullProvider(),
    )
    app = create_app(settings=settings, pipeline=pipe)
    return TestClient(app), pipe


def test_api_review_lifecycle(settings, fake_github, sample_repo):
    llm = FakeLLMProvider(default=llm_payload(sample_repo))
    client, pipe = _api_client(settings, fake_github, sample_repo, llm)

    health = client.get("/api/health").json()
    assert health["status"] == "ok"
    assert set(health["tools"]) == {"ruff", "bandit", "gitleaks"}
    assert "llm" in health

    created = client.post("/api/reviews", json={"pr_url": sample_repo.pr_url})
    assert created.status_code == 200, created.text
    report = created.json()
    review_id = report["id"]
    assert report["pr"]["number"] == 42
    assert report["findings"]

    fetched = client.get(f"/api/reviews/{review_id}")
    assert fetched.status_code == 200
    assert fetched.json()["id"] == review_id

    listed = client.get("/api/reviews").json()
    assert listed and listed[0]["id"] == review_id
    assert listed[0]["total_findings"] == len(report["findings"])

    md = client.get(f"/api/reviews/{review_id}/report.md")
    assert md.status_code == 200
    assert md.headers["content-type"].startswith("text/markdown")
    assert "# Mini Devin Code Review Report" in md.text
    assert "attachment" in md.headers["content-disposition"]

    js = client.get(f"/api/reviews/{review_id}/report.json")
    assert js.status_code == 200
    assert js.json()["id"] == review_id

    stats = client.get("/api/stats").json()
    assert stats["total_reviews"] == 1
    assert stats["total_findings"] == len(report["findings"])

    assert client.get("/api/reviews/does-not-exist").status_code == 404
    assert client.get("/api/reviews/bad%2Fid").status_code == 404

    # OpenAPI schema is available
    assert client.get("/openapi.json").status_code == 200


def test_api_validation_and_github_error_mapping(settings, fake_github, sample_repo):
    client, _ = _api_client(settings, fake_github, sample_repo)
    bad = client.post("/api/reviews", json={"pr_url": "https://gitlab.com/a/b"})
    assert bad.status_code == 400
    assert "github.com" in bad.json()["detail"].lower()

    repo_url = client.post("/api/reviews", json={"pr_url": "https://github.com/acme/demo"})
    assert repo_url.status_code == 400
    assert "pull request" in repo_url.json()["detail"].lower()

    too_short = client.post("/api/reviews", json={"pr_url": "x"})
    assert too_short.status_code == 422

    missing_gh = _NotFoundGitHub(sample_repo.pr_raw, sample_repo.files, sample_repo.contents)
    client2, _ = _api_client(settings, missing_gh, sample_repo)
    not_found = client2.post("/api/reviews", json={"pr_url": sample_repo.pr_url})
    assert not_found.status_code == 404
    assert "not found" in not_found.json()["detail"].lower()


def test_api_rate_limit(tmp_path, sample_repo, fake_github):
    limited_settings = Settings(
        _env_file=None,
        database_path=str(tmp_path / "limited.db"),
        llm_provider="none",
        run_external_tools=False,
        rate_limit_requests=1,
        rate_limit_window_seconds=60,
    )
    client, _ = _api_client(limited_settings, fake_github, sample_repo)
    first = client.post("/api/reviews", json={"pr_url": sample_repo.pr_url})
    assert first.status_code == 200
    second = client.post("/api/reviews", json={"pr_url": sample_repo.pr_url})
    assert second.status_code == 429
    assert "retry-after" in second.headers
    assert "rate limit" in second.json()["detail"].lower()


def test_local_backend_adapter(settings, sample_repo, fake_github, monkeypatch):
    backend = LocalBackend(settings)
    backend.pipeline._github = fake_github
    backend.pipeline._llm_provider = NullProvider()
    health = backend.health()
    assert health["mode"] == "local"
    report = backend.review(sample_repo.pr_url)
    assert report["pr"]["number"] == 42
    assert backend.get_report(report["id"])["id"] == report["id"]
    assert backend.list_reviews()
    assert backend.stats()["total_reviews"] == 1
    try:
        backend.review("https://gitlab.com/a/b")
        raise AssertionError("expected BackendError")
    except BackendError:
        pass
