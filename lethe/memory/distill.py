# SPDX-License-Identifier: Apache-2.0
"""Distillation : transforme les findings d'une campagne en leçons dé-identifiées.

Seuls les findings CONFIRMED ou EXPLOITED sont candidats.
Chaque leçon est vérifiée par verify_lesson() avant persistance.
"""

from __future__ import annotations

from lethe.gateway.vault import PrivacyVault
from lethe.memory.episodic import EpisodicMemory
from lethe.memory.longterm import Lesson, LongTermMemory
from lethe.memory.verify import is_safe
from lethe.orchestrator.qualifier import Finding, FindingStatus


def _finding_to_lesson(finding: Finding) -> Lesson:
    """Convertit un finding en leçon dé-identifiée.

    Remplace les placeholders par des classes génériques :
    - URL_001 → "web application"
    - IP_PRIVATE_001 → "internal host"
    - DOMAIN_001 → "target domain"
    - CRED_001, USER_001 → supprimés
    """
    import re

    def deidentify(text: str) -> str:
        text = re.sub(r"URL_\d+", "web application", text)
        text = re.sub(r"IP_(?:PRIVATE|PUBLIC)_\d+", "target host", text)
        text = re.sub(r"DOMAIN_\d+", "target domain", text)
        text = re.sub(r"HOST_INTERNAL_\d+", "internal host", text)
        text = re.sub(r"EMAIL_\d+", "email address", text)
        text = re.sub(r"(?:CRED|USER|PATH)_\d+", "", text)
        text = re.sub(r"\s{2,}", " ", text).strip()
        return text

    return Lesson(
        context_class="web",
        weakness=deidentify(finding.title),
        technique=deidentify(finding.technique),
        insight=deidentify(finding.evidence),
    )


def distill(
    findings: list[Finding],
    vault: PrivacyVault,
    longterm: LongTermMemory,
) -> tuple[int, int]:
    """Distille les findings en leçons et les persiste.

    Retourne (stored, rejected).
    """
    stored = 0
    rejected = 0

    for finding in findings:
        if finding.status == FindingStatus.UNCONFIRMED:
            continue

        lesson = _finding_to_lesson(finding)

        if is_safe(lesson, vault):
            longterm.store(lesson)
            stored += 1
        else:
            rejected += 1

    return stored, rejected
