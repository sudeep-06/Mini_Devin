"""SQLite metadata storage for reviews and findings."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from app.models import ReviewReport, ReviewSummary

_SCHEMA = """
CREATE TABLE IF NOT EXISTS reviews (
    id TEXT PRIMARY KEY,
    pr_url TEXT NOT NULL,
    repo TEXT NOT NULL,
    pr_number INTEGER NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    overall_risk TEXT NOT NULL DEFAULT 'none',
    total_findings INTEGER NOT NULL DEFAULT 0,
    counts_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    llm_provider TEXT NOT NULL DEFAULT 'none',
    report_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    review_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    file_path TEXT NOT NULL,
    line INTEGER NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    cwe TEXT,
    title TEXT NOT NULL,
    source TEXT NOT NULL,
    rule_id TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (review_id, finding_id)
);
CREATE INDEX IF NOT EXISTS idx_reviews_created ON reviews(created_at);
CREATE INDEX IF NOT EXISTS idx_findings_review ON findings(review_id);
"""


class Storage:
    def __init__(self, db_path: str = "data/mini_devin.db"):
        self.db_path = db_path
        if db_path != ":memory:":
            resolved = Path(db_path).expanduser().resolve()
            resolved.parent.mkdir(parents=True, exist_ok=True)
            self.db_path = str(resolved)
        with self._db() as conn:
            conn.executescript(_SCHEMA)

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def save_report(self, report: ReviewReport) -> None:
        pr = report.pr
        payload = report.model_dump_json()
        with self._db() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO reviews (id, pr_url, repo, pr_number, title, "
                "overall_risk, total_findings, counts_json, created_at, duration_ms, "
                "llm_provider, report_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    report.id,
                    pr.url,
                    pr.full_name,
                    pr.number,
                    pr.title,
                    report.overall_risk,
                    len(report.findings),
                    json.dumps(report.counts),
                    report.created_at,
                    report.stats.duration_ms,
                    report.llm.provider,
                    payload,
                ),
            )
            conn.execute("DELETE FROM findings WHERE review_id = ?", (report.id,))
            conn.executemany(
                "INSERT OR REPLACE INTO findings (review_id, finding_id, file_path, line, "
                "severity, category, cwe, title, source, rule_id, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                [
                    (
                        report.id,
                        f.id,
                        f.file_path,
                        f.line,
                        f.severity.value,
                        f.category.value,
                        f.cwe,
                        f.title,
                        f.source.value,
                        f.rule_id,
                        report.created_at,
                    )
                    for f in report.findings
                ],
            )

    def get_report(self, review_id: str) -> ReviewReport | None:
        with self._db() as conn:
            row = conn.execute(
                "SELECT report_json FROM reviews WHERE id = ?", (review_id,)
            ).fetchone()
        if row is None:
            return None
        try:
            return ReviewReport.model_validate_json(row["report_json"])
        except Exception:
            return None

    def list_reviews(self, limit: int = 50) -> list[ReviewSummary]:
        limit = max(1, min(int(limit), 200))
        with self._db() as conn:
            rows = conn.execute(
                "SELECT id, pr_url, repo, pr_number, title, overall_risk, total_findings, "
                "counts_json, created_at, duration_ms, llm_provider FROM reviews "
                "ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out: list[ReviewSummary] = []
        for row in rows:
            try:
                counts = json.loads(row["counts_json"] or "{}")
            except (TypeError, ValueError):
                counts = {}
            out.append(
                ReviewSummary(
                    id=row["id"],
                    pr_url=row["pr_url"],
                    repo=row["repo"],
                    pr_number=row["pr_number"],
                    title=row["title"],
                    overall_risk=row["overall_risk"],
                    total_findings=row["total_findings"],
                    counts=counts,
                    created_at=row["created_at"],
                    duration_ms=row["duration_ms"],
                    llm_provider=row["llm_provider"],
                )
            )
        return out

    def stats(self) -> dict:
        with self._db() as conn:
            total_reviews = conn.execute("SELECT COUNT(*) FROM reviews").fetchone()[0]
            total_findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            avg_duration = conn.execute(
                "SELECT COALESCE(AVG(duration_ms), 0) FROM reviews"
            ).fetchone()[0]
            sev_rows = conn.execute(
                "SELECT severity, COUNT(*) AS c FROM findings GROUP BY severity"
            ).fetchall()
            cat_rows = conn.execute(
                "SELECT category, COUNT(*) AS c FROM findings GROUP BY category ORDER BY c DESC"
            ).fetchall()
            risk_rows = conn.execute(
                "SELECT overall_risk, COUNT(*) AS c FROM reviews GROUP BY overall_risk"
            ).fetchall()
        by_severity = {s: 0 for s in ("critical", "high", "medium", "low")}
        for row in sev_rows:
            by_severity[row["severity"]] = row["c"]
        return {
            "total_reviews": total_reviews,
            "total_findings": total_findings,
            "avg_duration_ms": int(round(avg_duration or 0)),
            "by_severity": by_severity,
            "by_category": {row["category"]: row["c"] for row in cat_rows},
            "by_risk": {row["overall_risk"]: row["c"] for row in risk_rows},
        }
