# SPDX-License-Identifier: AGPL-3.0-or-later
"""Événement structuré : enregistrement unique émis par l'orchestrateur."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

EVENT_KINDS: frozenset[str] = frozenset(
    {
        "phase_start",
        "reasoning",
        "tool_call",
        "tool_result",
        "finding",
        "fact",
        "phase_end",
        "campaign_end",
        "refused",
        "error",
    }
)


@dataclass(frozen=True)
class Event:
    ts: str
    phase: str
    iteration: int
    kind: str
    data: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def now(cls, kind: str, phase: str, iteration: int, **data: Any) -> Event:
        if kind not in EVENT_KINDS:
            raise ValueError(f"unknown event kind: {kind!r}")
        ts = datetime.now(timezone.utc).isoformat()
        return cls(ts=ts, phase=phase, iteration=iteration, kind=kind, data=dict(data))

    def as_dict(self) -> dict[str, Any]:
        # Les clés réservées sont placées après le spread : elles gagnent toujours.
        return {
            **self.data,
            "ts": self.ts,
            "phase": self.phase,
            "iteration": self.iteration,
            "kind": self.kind,
        }
