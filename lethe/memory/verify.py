# SPDX-License-Identifier: Apache-2.0
"""Filtre anti-fuite : vérifie qu'aucune valeur réelle ni placeholder ne survit dans les leçons.

Utilise detect() de lethe.gateway.tokenizer pour scanner chaque leçon candidate.
"""

from __future__ import annotations

import re

from lethe.gateway.tokenizer import PLACEHOLDER_ANY_RE, detect
from lethe.gateway.vault import PrivacyVault
from lethe.memory.longterm import Lesson


_IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)


def verify_lesson(lesson: Lesson, vault: PrivacyVault) -> list[str]:
    """Vérifie qu'une leçon candidate est sûre pour la mémoire longue.

    Retourne une liste de raisons de rejet (vide = OK).

    Checks :
    1. Aucun placeholder (<CATEGORY>_<NNN>) ne doit subsister
    2. Aucune valeur connue du vault (via fingerprints) ne doit apparaître
    3. Aucune détection par detect() (IPs, emails, URLs, etc.)
    4. Aucune IP littérale
    """
    text = f"{lesson.context_class} {lesson.weakness} {lesson.technique} {lesson.insight}"
    reasons: list[str] = []

    if PLACEHOLDER_ANY_RE.search(text):
        reasons.append("contains placeholder tokens")

    fingerprints = vault.known_fingerprints()
    for word in text.split():
        fp = vault.fingerprint(word)
        if fp in fingerprints:
            reasons.append(f"contains known vault value: {word[:8]}...")
            break

    detections = detect(text)
    for d in detections:
        reasons.append(f"detect() found {d.category}: {d.value[:16]}...")
        break

    if _IP_RE.search(text):
        reasons.append("contains IP address")

    return reasons


def is_safe(lesson: Lesson, vault: PrivacyVault) -> bool:
    """Raccourci : True si la leçon passe la vérification."""
    return len(verify_lesson(lesson, vault)) == 0
