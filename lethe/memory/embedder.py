# SPDX-License-Identifier: AGPL-3.0-or-later
"""Embedder local : génère des embeddings sans API cloud."""

from __future__ import annotations

import hashlib
import struct


class LocalEmbedder:
    """Embedder local basé sur sentence-transformers (si disponible)
    ou fallback déterministe pour les tests.

    En production : sentence-transformers avec un modèle léger
    (all-MiniLM-L6-v2 ou paraphrase-multilingual-MiniLM-L12-v2).
    """

    def __init__(self, model_name: str = "all-MiniLM-L6-v2") -> None:
        self._model_name = model_name
        self._model = None
        try:
            from sentence_transformers import SentenceTransformer
            self._model = SentenceTransformer(model_name)
            self._dim = self._model.get_sentence_embedding_dimension()
        except ImportError:
            self._dim = 384

    @property
    def dimension(self) -> int:
        return self._dim

    def embed(self, text: str) -> list[float]:
        """Retourne un vecteur d'embedding pour le texte."""
        if self._model is not None:
            vec = self._model.encode(text, normalize_embeddings=True)
            return vec.tolist()
        return self._deterministic_embed(text)

    def embed_batch(self, texts: list[str]) -> list[list[float]]:
        if self._model is not None:
            vecs = self._model.encode(texts, normalize_embeddings=True)
            return [v.tolist() for v in vecs]
        return [self._deterministic_embed(t) for t in texts]

    def _deterministic_embed(self, text: str) -> list[float]:
        """Fallback déterministe pour les tests (hash-based, pas sémantique)."""
        h = hashlib.sha512(text.encode()).digest()
        repeats = (self._dim * 4 + len(h) - 1) // len(h)
        raw = (h * repeats)[: self._dim * 4]
        floats = list(struct.unpack(f"<{self._dim}f", raw))
        norm = max(sum(x * x for x in floats) ** 0.5, 1e-10)
        return [x / norm for x in floats]
