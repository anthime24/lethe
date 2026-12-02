# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mémoire épisodique : stockage intra-campagne en RAM."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class Episode:
    """Un épisode = un événement de la campagne en cours."""

    timestamp: datetime
    phase: str
    action: str
    result_summary: str
    findings_ids: list[int] = field(default_factory=list)


class EpisodicMemory:
    """Mémoire épisodique en RAM. Purgée à la fin de la campagne.

    Toutes les valeurs stockées sont en forme placeholder.
    """

    def __init__(self) -> None:
        self._episodes: list[Episode] = []

    def record(
        self,
        phase: str,
        action: str,
        result_summary: str,
        findings_ids: list[int] | None = None,
    ) -> Episode:
        ep = Episode(
            timestamp=datetime.now(timezone.utc),
            phase=phase,
            action=action,
            result_summary=result_summary,
            findings_ids=findings_ids or [],
        )
        self._episodes.append(ep)
        return ep

    def get_recent(self, n: int = 10) -> list[Episode]:
        return self._episodes[-n:]

    def get_phase(self, phase: str) -> list[Episode]:
        return [e for e in self._episodes if e.phase == phase]

    def all(self) -> list[Episode]:
        return list(self._episodes)

    def clear(self) -> None:
        self._episodes.clear()

    def __len__(self) -> int:
        return len(self._episodes)
