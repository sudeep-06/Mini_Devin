"""Optional local semantic similarity for near-duplicate findings.

When sentence-transformers and FAISS are installed and embeddings are enabled,
texts are embedded locally (CPU) and compared with a FAISS inner-product index.
Otherwise a deterministic character-trigram similarity is used, so the pipeline
never depends on heavy ML packages.
"""

from __future__ import annotations

import re


def _trigrams(text: str) -> set[str]:
    norm = re.sub(r"\s+", " ", (text or "").lower()).strip()
    if len(norm) < 3:
        return {norm} if norm else set()
    return {norm[i : i + 3] for i in range(len(norm) - 2)}


def trigram_similarity(a: str, b: str) -> float:
    sa, sb = _trigrams(a), _trigrams(b)
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


class Similarity:
    """Computes similarity between two texts using local embeddings or a fallback."""

    def __init__(self, enabled: bool = False, model_name: str = "sentence-transformers/all-MiniLM-L6-v2"):
        self.enabled = enabled
        self.model_name = model_name
        self._model = None
        self._faiss = None
        self._tried = False
        self._backend = "trigram-jaccard"

    @property
    def backend(self) -> str:
        """The similarity backend that has actually been used (or the fallback)."""
        return self._backend

    @property
    def status(self) -> str:
        """Human-readable status for health checks and reports."""
        if not self.enabled:
            return "trigram-jaccard (embeddings disabled)"
        if not self._tried:
            return "sentence-transformers+faiss (enabled, lazy load)"
        return self._backend

    def _ensure_loaded(self) -> None:
        if self._tried or not self.enabled:
            return
        self._tried = True
        try:
            # Import order matters on macOS arm64: importing faiss before
            # sentence-transformers (torch) segfaults because both ship
            # conflicting native libraries. Load torch-backed packages first.
            from sentence_transformers import SentenceTransformer  # type: ignore

            model = SentenceTransformer(self.model_name, device="cpu")
            import faiss  # type: ignore

            self._model = model
            self._faiss = faiss
            self._backend = "sentence-transformers+faiss"
        except Exception:
            self._model = None
            self._faiss = None
            self._backend = "trigram-jaccard"

    def similarity(self, a: str, b: str) -> float:
        """Return a similarity score in [0, 1] for two short texts."""
        self._ensure_loaded()
        if self._model is not None and self._faiss is not None:
            try:
                return self._embedding_similarity(a, b)
            except Exception:
                self._backend = "trigram-jaccard"
        return trigram_similarity(a, b)

    def _embedding_similarity(self, a: str, b: str) -> float:
        import numpy as np  # type: ignore

        embeddings = self._model.encode(
            [a or "", b or ""], normalize_embeddings=True, show_progress_bar=False
        )
        matrix = np.asarray(embeddings, dtype="float32")
        index = self._faiss.IndexFlatIP(matrix.shape[1])
        index.add(matrix)
        distances, _ = index.search(matrix[:1], 2)
        score = float(distances[0][1]) if distances.shape[1] > 1 else 0.0
        return max(0.0, min(1.0, score))
