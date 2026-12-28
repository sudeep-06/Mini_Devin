"""Backend adapters for the Streamlit UI.

The UI talks to the FastAPI backend when MINI_DEVIN_API_URL is set, otherwise it
runs the pipeline in-process (useful for Streamlit Community Cloud and local
single-process demos).
"""

from __future__ import annotations

from typing import Any

import httpx

from app.analyzers.llm import llm_status
from app.config import Settings
from app.github_client import GitHubError
from app.pipeline import ReviewPipeline
from app.utils import InvalidInputError


class BackendError(Exception):
    """User-facing error raised by a UI backend adapter."""


class LocalBackend:
    mode = "local"

    def __init__(self, settings: Settings):
        self.settings = settings
        self.pipeline = ReviewPipeline(settings=settings)

    def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "mode": "local",
            "llm": llm_status(self.settings),
            "embeddings": self.pipeline.similarity.status,
            "database": str(self.pipeline.storage.db_path),
        }

    def review(self, pr_url: str) -> dict[str, Any]:
        try:
            report = self.pipeline.run(pr_url)
        except InvalidInputError as exc:
            raise BackendError(str(exc)) from exc
        except GitHubError as exc:
            raise BackendError(exc.message) from exc
        except Exception as exc:  # keep internals out of the UI
            raise BackendError(f"Review failed: {type(exc).__name__}") from exc
        return report.model_dump(mode="json")

    def list_reviews(self, limit: int = 50) -> list[dict[str, Any]]:
        return [r.model_dump(mode="json") for r in self.pipeline.storage.list_reviews(limit)]

    def get_report(self, review_id: str) -> dict[str, Any] | None:
        report = self.pipeline.storage.get_report(review_id)
        return report.model_dump(mode="json") if report is not None else None

    def stats(self) -> dict[str, Any]:
        return self.pipeline.storage.stats()


class ApiBackend:
    mode = "api"

    def __init__(self, base_url: str, timeout: float = 30.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _request(self, method: str, path: str, timeout: float | None = None, **kwargs: Any) -> Any:
        try:
            with httpx.Client(timeout=timeout or self.timeout) as client:
                resp = client.request(method, f"{self.base_url}{path}", **kwargs)
        except httpx.TimeoutException as exc:
            raise BackendError("The backend request timed out.") from exc
        except httpx.HTTPError as exc:
            raise BackendError("Could not reach the Mini Devin backend.") from exc
        if resp.status_code >= 400:
            detail = ""
            try:
                body = resp.json()
                if isinstance(body, dict):
                    detail = str(body.get("detail") or "")
            except Exception:
                detail = resp.text[:200]
            raise BackendError(detail or f"Backend returned HTTP {resp.status_code}.")
        try:
            return resp.json()
        except Exception as exc:
            raise BackendError("The backend returned an invalid response.") from exc

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/api/health", timeout=5.0)

    def review(self, pr_url: str) -> dict[str, Any]:
        return self._request(
            "POST", "/api/reviews", json={"pr_url": pr_url}, timeout=max(self.timeout, 600.0)
        )

    def list_reviews(self, limit: int = 50) -> list[dict[str, Any]]:
        return self._request("GET", "/api/reviews", params={"limit": int(limit)})

    def get_report(self, review_id: str) -> dict[str, Any] | None:
        try:
            return self._request("GET", f"/api/reviews/{review_id}")
        except BackendError as exc:
            if "not found" in str(exc).lower():
                return None
            raise

    def stats(self) -> dict[str, Any]:
        return self._request("GET", "/api/stats")
