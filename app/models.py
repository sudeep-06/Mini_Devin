"""Pydantic data models used across the review pipeline, API and storage."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


SEVERITY_RANK: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low")


class Category(str, Enum):
    security = "security"
    bug = "bug"
    logic_error = "logic_error"
    runtime_error = "runtime_error"
    performance = "performance"
    error_handling = "error_handling"
    code_quality = "code_quality"
    dependency = "dependency"
    missing_test = "missing_test"


CATEGORY_FAMILY: dict[str, str] = {
    Category.security.value: "security",
    Category.bug.value: "correctness",
    Category.logic_error.value: "correctness",
    Category.runtime_error.value: "correctness",
    Category.error_handling.value: "correctness",
    Category.performance.value: "quality",
    Category.code_quality.value: "quality",
    Category.dependency.value: "quality",
    Category.missing_test.value: "tests",
}


class Source(str, Enum):
    static_rule = "static_rule"
    ast = "ast"
    treesitter = "treesitter"
    ruff = "ruff"
    bandit = "bandit"
    gitleaks = "gitleaks"
    heuristic = "heuristic"
    llm = "llm"


class LLMInfo(BaseModel):
    provider: str = "none"
    model: str | None = None
    used: bool = False
    note: str = ""


class Finding(BaseModel):
    id: str = ""
    title: str = Field(min_length=1, max_length=240)
    file_path: str
    line: int = Field(ge=1)
    severity: Severity
    category: Category
    cwe: str | None = None
    source: Source
    sources: list[str] = Field(default_factory=list)
    rule_id: str | None = None
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)
    explanation: str = ""
    suggestion: str = ""
    evidence: str = ""
    contains_secret: bool = False
    code_owners: list[str] = Field(default_factory=list)


class HunkLine(BaseModel):
    kind: Literal["add", "del", "context"]
    old_line: int | None = None
    new_line: int | None = None
    content: str = ""


class Hunk(BaseModel):
    old_start: int
    old_lines: int
    new_start: int
    new_lines: int
    section: str = ""
    lines: list[HunkLine] = Field(default_factory=list)


class FileDiff(BaseModel):
    path: str
    old_path: str | None = None
    status: str = "modified"
    additions: int = 0
    deletions: int = 0
    patch: str = ""
    hunks: list[Hunk] = Field(default_factory=list)
    language: str = "other"
    is_binary: bool = False
    is_test: bool = False
    content_available: bool = False
    truncated: bool = False


class PRInfo(BaseModel):
    owner: str
    repo: str
    number: int
    title: str = ""
    author: str = ""
    url: str
    html_url: str = ""
    state: str = "open"
    draft: bool = False
    base_ref: str = ""
    head_ref: str = ""
    base_sha: str = ""
    head_sha: str = ""
    body: str = ""
    changed_files: int = 0
    additions: int = 0
    deletions: int = 0
    created_at: str | None = None
    updated_at: str | None = None

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repo}"


class SkippedFile(BaseModel):
    path: str
    reason: str


class MissingTestNote(BaseModel):
    file_path: str
    line: int = 1
    symbols: list[str] = Field(default_factory=list)
    reason: str = ""
    test_files_changed: bool = False


class ReviewStats(BaseModel):
    files_changed: int = 0
    files_analyzed: int = 0
    additions: int = 0
    deletions: int = 0
    raw_findings: int = 0
    dropped_invalid: int = 0
    merged_duplicates: int = 0
    duration_ms: int = 0


class ReviewReport(BaseModel):
    id: str
    pr: PRInfo
    summary: str = ""
    overall_risk: str = "none"
    counts: dict[str, int] = Field(default_factory=dict)
    category_counts: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    missing_test_recommendations: list[MissingTestNote] = Field(default_factory=list)
    improvements: list[str] = Field(default_factory=list)
    suggested_reviewers: list[str] = Field(default_factory=list)
    files: list[FileDiff] = Field(default_factory=list)
    skipped_files: list[SkippedFile] = Field(default_factory=list)
    tools: dict[str, str] = Field(default_factory=dict)
    llm: LLMInfo = Field(default_factory=LLMInfo)
    warnings: list[str] = Field(default_factory=list)
    stats: ReviewStats = Field(default_factory=ReviewStats)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def by_severity(self, severity: str) -> list[Finding]:
        return [f for f in self.findings if f.severity.value == severity]

    def security_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.category == Category.security]


class ReviewSummary(BaseModel):
    id: str
    pr_url: str
    repo: str
    pr_number: int
    title: str = ""
    overall_risk: str = "none"
    total_findings: int = 0
    counts: dict[str, int] = Field(default_factory=dict)
    created_at: str = ""
    duration_ms: int = 0
    llm_provider: str = "none"
