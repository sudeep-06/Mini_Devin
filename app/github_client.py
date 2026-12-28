"""GitHub REST API client.

Only read-only endpoints are used. Public repositories work without a token.
The optional token is sent only to the configured GitHub API host and is never
logged or included in error messages.
"""

from __future__ import annotations

import base64
import time
from typing import Any
from urllib.parse import quote

import httpx

from app.config import Settings
from app.utils import safe_rel_path


class GitHubError(Exception):
    """Error raised for GitHub API failures with an HTTP status hint."""

    def __init__(self, message: str, status_code: int = 502):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class GitHubClient:
    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None):
        self.settings = settings
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "mini-devin/0.1",
        }
        token = settings.github_token.get_secret_value() if settings.github_token else ""
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self._client = httpx.Client(
            base_url=settings.github_api_url.rstrip("/"),
            headers=headers,
            timeout=settings.github_timeout_seconds,
            transport=transport,
            follow_redirects=False,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> GitHubClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _repo_path(owner: str, repo: str) -> str:
        return f"/repos/{quote(owner, safe='')}/{quote(repo, safe='')}"

    @staticmethod
    def _status_for(resp: httpx.Response) -> int:
        code = resp.status_code
        body = (resp.text or "").lower()
        if code == 404:
            return 404
        if code in (403, 429) and "rate limit" in body:
            return 429
        if code in (401, 403):
            return 403
        if code == 422:
            return 422
        return 502

    @staticmethod
    def _message_for(resp: httpx.Response) -> str:
        code = resp.status_code
        body = (resp.text or "").lower()
        if code == 404:
            return (
                "GitHub resource not found. Check the repository, PR number, "
                "and that it is public (or set GITHUB_TOKEN for private access)."
            )
        if code in (403, 429) and "rate limit" in body:
            return (
                "GitHub API rate limit reached. Set GITHUB_TOKEN to raise the limit, "
                "or try again later."
            )
        if code == 401:
            return "GitHub rejected the configured token. Check GITHUB_TOKEN."
        if code == 403:
            return "GitHub denied access to this resource."
        if code == 422:
            return "GitHub could not process the request (invalid pull request reference)."
        return f"GitHub API request failed with status {code}."

    def _get(self, path: str, params: dict[str, Any] | None = None) -> httpx.Response:
        attempts = 2
        last_error: GitHubError | None = None
        for attempt in range(attempts):
            try:
                resp = self._client.get(path, params=params)
            except httpx.TimeoutException as exc:
                last_error = GitHubError("GitHub request timed out.", 504)
                if attempt + 1 < attempts:
                    time.sleep(0.4)
                    continue
                raise last_error from exc
            except httpx.HTTPError as exc:
                raise GitHubError("Could not reach GitHub.", 502) from exc
            if resp.status_code == 200:
                return resp
            if resp.status_code in (429, 500, 502, 503, 504) and attempt + 1 < attempts:
                time.sleep(0.6)
                continue
            raise GitHubError(self._message_for(resp), self._status_for(resp))
        raise last_error or GitHubError("GitHub request failed.", 502)

    # ------------------------------------------------------------------- public
    def get_pull(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        resp = self._get(f"{self._repo_path(owner, repo)}/pulls/{int(number)}")
        data = resp.json()
        if not isinstance(data, dict):
            raise GitHubError("Unexpected response from GitHub.", 502)
        return data

    def list_pull_files(
        self, owner: str, repo: str, number: int, max_files: int | None = None
    ) -> tuple[list[dict[str, Any]], bool]:
        limit = max_files if max_files is not None else self.settings.max_changed_files
        items: list[dict[str, Any]] = []
        truncated = False
        page = 1
        while page <= 10:
            resp = self._get(
                f"{self._repo_path(owner, repo)}/pulls/{int(number)}/files",
                params={"per_page": 100, "page": page},
            )
            batch = resp.json()
            if not isinstance(batch, list):
                break
            for item in batch:
                if len(items) >= limit:
                    truncated = True
                    break
                if isinstance(item, dict):
                    items.append(item)
            if truncated or len(batch) < 100:
                break
            page += 1
        return items, truncated

    def get_file_text(self, owner: str, repo: str, path: str, ref: str) -> str | None:
        """Return UTF-8 text of a repository file at ``ref`` or None if skipped."""
        if not safe_rel_path(path):
            return None
        if not ref or any(c.isspace() for c in ref):
            return None
        resp = self._get(
            f"{self._repo_path(owner, repo)}/contents/{quote(path, safe='/')}",
            params={"ref": ref},
        )
        data = resp.json()
        if not isinstance(data, dict) or data.get("type") != "file":
            return None
        try:
            size = int(data.get("size") or 0)
        except (TypeError, ValueError):
            size = 0
        if size > self.settings.max_context_file_bytes:
            return None
        if data.get("encoding") != "base64":
            return None
        try:
            raw = base64.b64decode(data.get("content") or "", validate=False)
        except Exception:
            return None
        if len(raw) > self.settings.max_context_file_bytes:
            return None
        if b"\x00" in raw[:4096]:
            return None
        return raw.decode("utf-8", errors="replace")
