# SPDX-License-Identifier: AGPL-3.0-or-later
"""Extraction du verdict d'un outil d'exploitation (Mur B).

La sortie brute d'un outil (sqlmap, nuclei) est dominée par une bannière et du bruit ; sa
conclusion (« is injectable », payload, sévérité) y est noyée, et la troncature de l'extrait
d'événement ne capture que la bannière. ``summarize`` remonte les lignes-clés et dit si une
faille est confirmée, pour les afficher en tête de sortie et permettre l'auto-report.

Entrée : une sortie DÉJÀ re-tokenisée par le gateway (le verdict reste donc en placeholders)."""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["Verdict", "summarize"]


@dataclass(frozen=True)
class Verdict:
    """Conclusion d'un outil. ``severity`` vaut "" quand rien n'est confirmé."""

    confirmed: bool
    summary: str
    severity: str = ""


# Lignes de sqlmap qui portent la preuve d'une injection.
_SQLMAP_MARKERS = (
    "is vulnerable",
    "identified the following injection point",
    "parameter:",
    "type:",
    "title:",
    "payload:",
    "back-end dbms:",
    "available databases",
)
_SQLMAP_POSITIVE = ("is vulnerable", "identified the following injection point")
_SQLMAP_NEGATIVE = ("do not appear to be injectable", "does not seem to be injectable")

_NUCLEI_CONFIRMED = ("[critical]", "[high]")


def _sqlmap(output: str) -> Verdict:
    low = output.lower()
    if any(neg in low for neg in _SQLMAP_NEGATIVE):
        return Verdict(False, "")
    if not any(pos in low for pos in _SQLMAP_POSITIVE):
        return Verdict(False, "")
    lines = [
        line.strip()
        for line in output.splitlines()
        if any(marker in line.lower() for marker in _SQLMAP_MARKERS)
    ]
    return Verdict(True, "\n".join(lines[:12]), "high")


def _nuclei(output: str) -> Verdict:
    hits = [
        line.strip()
        for line in output.splitlines()
        if any(sev in line.lower() for sev in _NUCLEI_CONFIRMED)
    ]
    if not hits:
        return Verdict(False, "")
    severity = "critical" if any("[critical]" in h.lower() for h in hits) else "high"
    return Verdict(True, "\n".join(hits[:12]), severity)


def summarize(tool_name: str, output: str) -> Verdict:
    """Verdict d'un outil ; ``Verdict(False, "")`` pour un outil sans signature connue."""
    output = output or ""
    if tool_name == "sqlmap":
        return _sqlmap(output)
    if tool_name == "nuclei":
        return _nuclei(output)
    return Verdict(False, "")
