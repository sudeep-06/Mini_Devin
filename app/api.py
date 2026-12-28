"""FastAPI backend for Mini Devin."""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict, deque

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from app import __version__
from app.analyzers.llm import llm_status
from app.analyzers.tools import tool_availability
from app.config import Settings, get_settings
from app.github_client import GitHubError
from app.models import ReviewReport, ReviewSummary
from app.pipeline import ReviewPipeline
from app.report import generate_json, generate_markdown
from app.utils import InvalidInputError

_REVIEW_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,80}$")


class ReviewRequest(BaseModel):
    pr_url: str = Field(
        min_length=8,
        max_length=500,
        description="GitHub Pull Request URL, e.g. https://github.com/owner/repo/pull/123",
    )


class RateLimiter:
    """Simple in-memory sliding-window rate limiter (per client key)."""

    def __init__(self, max_requests: int, window_seconds: int):
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1, int(window_seconds))
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > self.window_seconds:
                hits.popleft()
            if len(hits) >= self.max_requests:
                retry_after = int(self.window_seconds - (now - hits[0])) + 1
                return False, max(retry_after, 1)
            hits.append(now)
            return True, 0


def _client_key(request: Request) -> str:
    # Use the socket peer address only. Forwarding headers can be spoofed by clients.
    return request.client.host if request.client else "unknown"


def create_app(
    settings: Settings | None = None, pipeline: ReviewPipeline | None = None
) -> FastAPI:
    settings = settings or get_settings()
    app_pipeline = pipeline or ReviewPipeline(settings=settings)
    storage = app_pipeline.storage
    limiter = RateLimiter(settings.rate_limit_requests, settings.rate_limit_window_seconds)

    app = FastAPI(
        title="Mini Devin API",
        version=__version__,
        description=(
            "AI-powered code review for GitHub pull requests: deterministic static analysis "
            "plus optional local LLM review, with every finding validated against the PR diff."
        ),
    )
    app.state.pipeline = app_pipeline
    app.state.settings = settings
    app.state.storage = storage
    app.state.rate_limiter = limiter

    def get_report_or_404(review_id: str) -> ReviewReport:
        if not _REVIEW_ID_RE.match(review_id or ""):
            raise HTTPException(status_code=404, detail="Review not found.")
        report = storage.get_report(review_id)
        if report is None:
            raise HTTPException(status_code=404, detail="Review not found.")
        return report

    @app.get("/", tags=["meta"])
    def root() -> dict:
        return {
            "name": "Mini Devin API",
            "version": __version__,
            "docs": "/docs",
            "openapi": "/openapi.json",
            "health": "/api/health",
        }

    @app.get("/api/health", tags=["meta"])
    def health() -> dict:
        return {
            "status": "ok",
            "version": __version__,
            "tools": tool_availability(settings),
            "llm": llm_status(settings),
            "embeddings": app_pipeline.similarity.status,
            "rate_limit": {
                "requests": settings.rate_limit_requests,
                "window_seconds": settings.rate_limit_window_seconds,
            },
        }

    @app.post("/api/reviews", response_model=ReviewReport, tags=["reviews"])
    def create_review(payload: ReviewRequest, request: Request) -> ReviewReport:
        allowed, retry_after = limiter.allow(_client_key(request))
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )
        try:
            return app_pipeline.run(payload.pr_url)
        except InvalidInputError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except GitHubError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    @app.get("/api/reviews", response_model=list[ReviewSummary], tags=["reviews"])
    def list_reviews(limit: int = Query(default=20, ge=1, le=200)) -> list[ReviewSummary]:
        return storage.list_reviews(limit=limit)

    @app.get("/api/reviews/{review_id}", response_model=ReviewReport, tags=["reviews"])
    def get_review(review_id: str) -> ReviewReport:
        return get_report_or_404(review_id)

    @app.get("/api/reviews/{review_id}/report.md", tags=["reports"])
    def get_report_markdown(review_id: str) -> Response:
        report = get_report_or_404(review_id)
        return PlainTextResponse(
            generate_markdown(report),
            media_type="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="review-{report.id}.md"'
            },
        )

    @app.get("/api/reviews/{review_id}/report.json", tags=["reports"])
    def get_report_json(review_id: str) -> Response:
        report = get_report_or_404(review_id)
        return Response(
            content=generate_json(report),
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="review-{report.id}.json"'
            },
        )

    @app.get("/api/stats", tags=["meta"])
    def stats() -> dict:
        return storage.stats()

    return app
