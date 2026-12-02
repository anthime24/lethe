# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mémoire longue : leçons cross-campagne avec recherche sémantique.

Deux backends :
- PostgreSQL + pgvector (production)
- SQLite en RAM (tests, dev sans PG)
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone

from lethe.memory.embedder import LocalEmbedder


@dataclass
class Lesson:
    """Une leçon dé-identifiée issue d'une campagne passée."""

    id: int | None = None
    context_class: str = ""
    weakness: str = ""
    technique: str = ""
    insight: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class LongTermMemory:
    """Mémoire longue avec recherche sémantique.

    Backend SQLite pour v1 (pgvector en v2).
    Les leçons stockées ne contiennent AUCUNE valeur réelle ni placeholder.
    """

    def __init__(
        self,
        db_url: str | None = None,
        embedder: LocalEmbedder | None = None,
    ) -> None:
        self._embedder = embedder or LocalEmbedder()
        self._conn = sqlite3.connect(db_url or ":memory:")
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS lessons (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                context_class TEXT NOT NULL,
                weakness TEXT NOT NULL,
                technique TEXT NOT NULL,
                insight TEXT NOT NULL,
                embedding TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        self._conn.commit()

    def store(self, lesson: Lesson) -> int:
        text = f"{lesson.context_class} {lesson.weakness} {lesson.technique} {lesson.insight}"
        vec = self._embedder.embed(text)
        cur = self._conn.execute(
            "INSERT INTO lessons (context_class, weakness, technique, insight, embedding, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                lesson.context_class,
                lesson.weakness,
                lesson.technique,
                lesson.insight,
                json.dumps(vec),
                lesson.created_at.isoformat(),
            ),
        )
        self._conn.commit()
        lesson.id = cur.lastrowid
        return cur.lastrowid  # type: ignore[return-value]

    def search(self, query: str, limit: int = 5) -> list[Lesson]:
        """Recherche sémantique par cosine similarity."""
        q_vec = self._embedder.embed(query)
        rows = self._conn.execute(
            "SELECT id, context_class, weakness, technique, insight, embedding, created_at FROM lessons"
        ).fetchall()

        scored = []
        for row in rows:
            stored_vec = json.loads(row[5])
            sim = self._cosine(q_vec, stored_vec)
            scored.append((sim, row))

        scored.sort(key=lambda x: x[0], reverse=True)

        results = []
        for _, row in scored[:limit]:
            results.append(Lesson(
                id=row[0],
                context_class=row[1],
                weakness=row[2],
                technique=row[3],
                insight=row[4],
                created_at=datetime.fromisoformat(row[6]),
            ))
        return results

    def list_all(self) -> list[Lesson]:
        rows = self._conn.execute(
            "SELECT id, context_class, weakness, technique, insight, created_at FROM lessons"
        ).fetchall()
        return [
            Lesson(id=r[0], context_class=r[1], weakness=r[2],
                   technique=r[3], insight=r[4],
                   created_at=datetime.fromisoformat(r[5]))
            for r in rows
        ]

    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM lessons").fetchone()[0]

    @staticmethod
    def _cosine(a: list[float], b: list[float]) -> float:
        dot = sum(x * y for x, y in zip(a, b))
        na = sum(x * x for x in a) ** 0.5
        nb = sum(x * x for x in b) ** 0.5
        if na < 1e-10 or nb < 1e-10:
            return 0.0
        return dot / (na * nb)

    def close(self) -> None:
        self._conn.close()
