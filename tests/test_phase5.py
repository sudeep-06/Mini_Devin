"""Tests for Phase 5: private repo auth, CODEOWNERS tagging and Docker files."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import httpx
import pytest

from app.codeowners import owners_for_path, parse_codeowners
from app.config import Settings
from app.github_client import GitHubClient, GitHubError


def test_codeowners_parse_and_match_last_rule_wins():
    rules = parse_codeowners(
        """
        # comment
        * @acme/core
        /app/users.py @alice @acme/security
        /web/*.js @acme/web
        docs/ @acme/docs
        *.md @acme/writers
        """
    )
    assert owners_for_path(rules, "app/users.py") == ["@alice", "@acme/security"]
    assert owners_for_path(rules, "web/app.js") == ["@acme/web"]
    assert owners_for_path(rules, "tests/test_users.py") == ["@acme/core"]
    assert owners_for_path(rules, "docs/guide.md") == ["@acme/writers"]
    assert owners_for_path(rules, "docs/deep/page/guide.md") == ["@acme/writers"]
    assert owners_for_path(parse_codeowners("*.py @py\n"), "deep/path/a.py") == ["@py"]
    assert owners_for_path([], "app/users.py") == []


def test_github_client_sends_token_for_private_repos():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"number": 7, "title": "Private PR"})

    settings = Settings(
        _env_file=None,
        github_token="ghp_testtoken",
        github_app_id=None,
        github_app_installation_id=None,
    )
    client = GitHubClient(settings, transport=httpx.MockTransport(handler))
    try:
        pr = client.get_pull("acme", "private-repo", 7)
    finally:
        client.close()
    assert pr["number"] == 7
    assert seen[0].headers["Authorization"] == "Bearer ghp_testtoken"
    assert "/repos/acme/private-repo/pulls/7" in str(seen[0].url)


def test_github_app_exchanges_jwt_for_installation_token():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((f"{request.method} {request.url.path}", request.headers.get("Authorization", "")))
        if request.url.path == "/app/installations/99/access_tokens":
            return httpx.Response(
                201,
                json={"token": "ghs_installation_token", "expires_at": "2099-01-01T00:00:00Z"},
            )
        if request.url.path == "/repos/acme/private-repo/pulls/5":
            return httpx.Response(200, json={"number": 5, "title": "App PR"})
        return httpx.Response(404, json={"message": "Not Found"})

    settings = Settings(
        _env_file=None,
        github_token=None,
        github_app_id="12345",
        github_app_installation_id=99,
        github_app_private_key=pem,
    )
    assert settings.github_auth_mode() == "github_app"
    client = GitHubClient(settings, transport=httpx.MockTransport(handler))
    try:
        pr = client.get_pull("acme", "private-repo", 5)
        # A second call reuses the cached installation token.
        pr2 = client.get_pull("acme", "private-repo", 5)
    finally:
        client.close()

    assert pr["number"] == 5 and pr2["number"] == 5
    assert seen[0][0] == "POST /app/installations/99/access_tokens"
    jwt = seen[0][1].split(" ", 1)[1]
    header_b64, payload_b64, _signature = jwt.split(".")
    header = json.loads(base64.urlsafe_b64decode(header_b64 + "=="))
    payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "=="))
    assert header["alg"] == "RS256"
    assert payload["iss"] == "12345"
    assert seen[1] == ("GET /repos/acme/private-repo/pulls/5", "Bearer ghs_installation_token")
    assert seen[2] == ("GET /repos/acme/private-repo/pulls/5", "Bearer ghs_installation_token")
    assert sum(1 for call, _ in seen if call.startswith("POST")) == 1


def test_github_app_requires_private_key_file(monkeypatch, tmp_path):
    settings = Settings(
        _env_file=None,
        github_token=None,
        github_app_id="1",
        github_app_installation_id=2,
        github_app_private_key_path=str(tmp_path / "missing.pem"),
    )
    with pytest.raises(GitHubError):
        GitHubClient(settings)


def test_docker_deployment_files_exist():
    root = Path(__file__).resolve().parent.parent
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "USER appuser" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "8000" in dockerfile and "gitleaks" in dockerfile
    assert "api:" in compose and "ui:" in compose
    assert "MINI_DEVIN_API_URL" in compose
