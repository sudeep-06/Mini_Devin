"""GitHub REST API client.

Only read-only endpoints are used. Public repositories work without a token.
The optional token is sent only to the configured GitHub API host and is never
logged or included in error messages.
"""

from __future__ import annotations

import base64
import json
import time
from datetime import datetime, timezone
from pathlib import Path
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


def _message_for(resp: httpx.Response) -> str:
    code = resp.status_code
    body = (resp.text or "").lower()
    if code == 404:
        return (
            "GitHub resource not found. Check the repository, PR number, and that you "
            "have access. Public repositories work without credentials; set GITHUB_TOKEN "
            "or the GITHUB_APP_* settings for private repositories."
        )
    if code in (403, 429) and "rate limit" in body:
        return (
            "GitHub API rate limit reached. Set GITHUB_TOKEN or a GitHub App to raise "
            "the limit, or try again later."
        )
    if code == 401:
        return "GitHub rejected the configured credentials. Check GITHUB_TOKEN or the GITHUB_APP_* settings."
    if code == 403:
        return (
            "GitHub denied access to this resource. Check the token or GitHub App "
            "permissions (Pull requests: read, Contents: read)."
        )
    if code == 422:
        return "GitHub could not process the request (invalid pull request reference)."
    return f"GitHub API request failed with status {code}."


class GitHubAppAuth:
    """Create short-lived installation tokens for a GitHub App (RS256 JWT exchange)."""

    def __init__(self, app_id: str, private_key_pem: str, installation_id: int):
        self.app_id = str(app_id)
        self.private_key_pem = private_key_pem
        self.installation_id = int(installation_id)
        self._access_token: str | None = None
        self._expires_at = 0.0

    @staticmethod
    def _b64url(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    def app_jwt(self) -> str:
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding
        except ImportError as exc:
            raise GitHubError(
                "GitHub App authentication needs the cryptography package.", 500
            ) from exc
        now = int(time.time())
        header = self._b64url(
            json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode()
        )
        payload = self._b64url(
            json.dumps(
                {"iat": now - 60, "exp": now + 540, "iss": self.app_id},
                separators=(",", ":"),
            ).encode()
        )
        signing_input = f"{header}.{payload}".encode("ascii")
        try:
            key = serialization.load_pem_private_key(
                self.private_key_pem.encode("utf-8"), password=None
            )
            signature = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        except Exception as exc:
            raise GitHubError("GitHub App private key is invalid.", 500) from exc
        return f"{header}.{payload}.{self._b64url(signature)}"

    def invalidate(self) -> None:
        self._access_token = None
        self._expires_at = 0.0

    def get_token(self, client: httpx.Client) -> str:
        if self._access_token and time.time() < self._expires_at - 60:
            return self._access_token
        try:
            resp = client.post(
                f"/app/installations/{self.installation_id}/access_tokens",
                headers={"Authorization": f"Bearer {self.app_jwt()}"},
            )
        except httpx.TimeoutException as exc:
            raise GitHubError("GitHub App token request timed out.", 504) from exc
        except httpx.HTTPError as exc:
            raise GitHubError("Could not reach GitHub for the App token.", 502) from exc
        if resp.status_code != 201:
            raise GitHubError(_message_for(resp), _status_for(resp))
        try:
            data = resp.json()
        except ValueError as exc:
            raise GitHubError("GitHub App token response was not JSON.", 502) from exc
        token = str((data.get("token") if isinstance(data, dict) else "") or "")
        if not token:
            raise GitHubError("GitHub App token response did not include a token.", 502)
        expires_at = time.time() + 3000
        raw_exp = data.get("expires_at") if isinstance(data, dict) else None
        if raw_exp:
            try:
                parsed = datetime.fromisoformat(str(raw_exp).replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                expires_at = parsed.timestamp()
            except ValueError:
                pass
        self._access_token = token
        self._expires_at = expires_at
        return token


class GitHubClient:
    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None):
        self.settings = settings
        self._token = settings.github_token.get_secret_value() if settings.github_token else ""
        self._app_auth: GitHubAppAuth | None = None
        if settings.github_app_configured():
            pem = (
                settings.github_app_private_key.get_secret_value()
                if settings.github_app_private_key
                else ""
            )
            if not pem and settings.github_app_private_key_path:
                try:
                    pem = Path(settings.github_app_private_key_path).read_text(encoding="utf-8")
                except OSError as exc:
                    raise GitHubError(
                        "Could not read GITHUB_APP_PRIVATE_KEY_PATH.", 500
                    ) from exc
            self._app_auth = GitHubAppAuth(
                str(settings.github_app_id), pem, int(settings.github_app_installation_id or 0)
            )
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "mini-devin/0.1",
        }
        self._client = httpx.Client(
            base_url=settings.github_api_url.rstrip("/"),
            headers=headers,
            timeout=settings.github_timeout_seconds,
            transport=transport,
            follow_redirects=False,
        )

    def _auth_headers(self) -> dict[str, str]:
        if self._app_auth is not None:
            return {"Authorization": f"Bearer {self._app_auth.get_token(self._client)}"}
        if self._token:
            return {"Authorization": f"Bearer {self._token}"}
        return {}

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

    def _get(self, path: str, params: dict[str, Any] | None = None) -> httpx.Response:
        attempts = 2
        retried_unauthorized = False
        last_error: GitHubError | None = None
        attempt = 0
        while attempt < attempts:
            try:
                resp = self._client.get(path, params=params, headers=self._auth_headers())
            except httpx.TimeoutException as exc:
                last_error = GitHubError("GitHub request timed out.", 504)
                attempt += 1
                if attempt < attempts:
                    time.sleep(0.4)
                    continue
                raise last_error from exc
            except httpx.HTTPError as exc:
                raise GitHubError("Could not reach GitHub.", 502) from exc
            if resp.status_code == 200:
                return resp
            if resp.status_code == 401 and self._app_auth is not None and not retried_unauthorized:
                # The installation token may have expired. Refresh it once.
                self._app_auth.invalidate()
                retried_unauthorized = True
                continue
            if resp.status_code in (429, 500, 502, 503, 504):
                attempt += 1
                if attempt < attempts:
                    time.sleep(0.6)
                    continue
            raise GitHubError(_message_for(resp), _status_for(resp))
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
