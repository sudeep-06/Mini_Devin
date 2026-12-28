"""Integration tests for the optional Sentence Transformers + FAISS path.

Skipped by default because loading the model takes seconds and ~440 MB RSS.
Run with:

    RUN_EMBEDDING_TESTS=1 .venv/bin/pytest tests/test_embeddings_integration.py
"""

from __future__ import annotations

import json
import os

import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("RUN_EMBEDDING_TESTS") != "1",
    reason="Set RUN_EMBEDDING_TESTS=1 to run embedding integration tests.",
)

# Import sentence-transformers before faiss (required on macOS arm64).
pytest.importorskip("sentence_transformers")
pytest.importorskip("faiss")

from app.embeddings import Similarity, trigram_similarity  # noqa: E402
from app.findings import dedupe_findings  # noqa: E402
from app.models import Category, Finding, Severity, Source  # noqa: E402
from app.pipeline import ReviewPipeline  # noqa: E402
from tests.conftest import FakeGitHub, FakeLLMProvider  # noqa: E402

LOOP_TITLE_A = "Loop iterates one element past the end of the array"
LOOP_EXPL_A = "The loop uses <= with len(), so it reads one index past the end."
LOOP_TITLE_B = "Array loop goes past the last valid element"
LOOP_EXPL_B = "Using i <= len(items) accesses an index that does not exist."


def _finding(title: str, explanation: str, line: int, source: Source) -> Finding:
    return Finding(
        title=title,
        file_path="app/loop.py",
        line=line,
        severity=Severity.medium,
        category=Category.bug,
        cwe=None,
        source=source,
        sources=[source.value],
        rule_id="llm" if source == Source.llm else "custom-check",
        explanation=explanation,
        suggestion="Use `i < len(items)`.",
        evidence="for i in range(len(items) + 1):",
    )


def test_similarity_uses_sentence_transformers_and_faiss():
    sim = Similarity(enabled=True)
    assert sim.status == "sentence-transformers+faiss (enabled, lazy load)"
    score = sim.similarity(LOOP_TITLE_A, LOOP_TITLE_A)
    assert sim.backend == "sentence-transformers+faiss"
    assert sim.status == "sentence-transformers+faiss"
    assert score == pytest.approx(1.0, abs=1e-3)

    paraphrase = sim.similarity(
        f"{LOOP_TITLE_A}. {LOOP_EXPL_A}", f"{LOOP_TITLE_B}. {LOOP_EXPL_B}"
    )
    unrelated = sim.similarity(
        f"{LOOP_TITLE_A}. {LOOP_EXPL_A}",
        "Unused import os. The import statement is never referenced in this module.",
    )
    assert paraphrase >= 0.70
    assert unrelated < 0.3
    # The fallback similarity is much lower for the same paraphrase pair.
    assert trigram_similarity(
        f"{LOOP_TITLE_A}. {LOOP_EXPL_A}", f"{LOOP_TITLE_B}. {LOOP_EXPL_B}"
    ) < 0.70


def test_dedupe_merges_adjacent_llm_paraphrase_only_with_embeddings():
    static_finding = _finding(LOOP_TITLE_A, LOOP_EXPL_A, 10, Source.static_rule)
    llm_finding = _finding(LOOP_TITLE_B, LOOP_EXPL_B, 11, Source.llm)

    fallback_kept, fallback_merged = dedupe_findings(
        [static_finding, llm_finding], Similarity(enabled=False)
    )
    assert fallback_merged == 0
    assert len(fallback_kept) == 2

    semantic = Similarity(enabled=True)
    kept, merged = dedupe_findings([static_finding, llm_finding], semantic)
    assert semantic.backend == "sentence-transformers+faiss"
    assert merged == 1
    assert len(kept) == 1
    assert set(kept[0].sources) == {"static_rule", "llm"}


def test_pipeline_with_embeddings_enabled_merges_llm_duplicate(tmp_path, sample_repo):
    from app.config import Settings

    settings = Settings(
        _env_file=None,
        database_path=str(tmp_path / "emb.db"),
        llm_provider="none",
        run_external_tools=False,
        enable_embeddings=True,
    )
    line_a = sample_repo.lines["users_bare_except"]
    payload = json.dumps(
        {
            "findings": [
                {
                    "title": LOOP_TITLE_A,
                    "file_path": "app/users.py",
                    "line": line_a,
                    "severity": "medium",
                    "category": "bug",
                    "cwe": None,
                    "confidence": 0.6,
                    "explanation": LOOP_EXPL_A,
                    "suggestion": "Use a strict upper bound.",
                },
                {
                    "title": LOOP_TITLE_B,
                    "file_path": "app/users.py",
                    "line": line_a + 1,
                    "severity": "medium",
                    "category": "bug",
                    "cwe": None,
                    "confidence": 0.6,
                    "explanation": LOOP_EXPL_B,
                    "suggestion": "Stop before len(items).",
                },
            ]
        }
    )
    github = FakeGitHub(sample_repo.pr_raw, sample_repo.files, sample_repo.contents)
    llm = FakeLLMProvider(default=payload)
    pipeline = ReviewPipeline(settings=settings, github=github, llm_provider=llm)
    report = pipeline.run(sample_repo.pr_url)

    assert report.tools["embeddings"] == "sentence-transformers+faiss"
    assert pipeline.similarity.backend == "sentence-transformers+faiss"
    loop_findings = [
        f for f in report.findings
        if f.title in {LOOP_TITLE_A, LOOP_TITLE_B} and f.source == Source.llm
    ]
    assert len(loop_findings) == 1
    assert loop_findings[0].line == line_a
    assert report.stats.merged_duplicates >= 1
