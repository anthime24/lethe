# SPDX-License-Identifier: AGPL-3.0-or-later
"""Filtre anti-fuite : vérifie qu'aucune valeur réelle ne survit dans les leçons et les facts.

Utilise detect() de lethe.gateway.tokenizer pour scanner chaque texte candidat. Les leçons
(mémoire longue) refusent en plus tout placeholder ; les facts (mémoire de travail) l'acceptent.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from lethe.gateway.tokenizer import PLACEHOLDER_ANY_RE, detect
from lethe.gateway.vault import PrivacyVault
from lethe.memory.longterm import Lesson


_IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

_WHITESPACE_RE = re.compile(r"\s+")
_NON_WORD_RE = re.compile(r"\W+")

# Fenêtre des sous-chaînes testées par le scan "collé" : en deçà de _GLUED_MIN_LEN, une valeur
# collée sans séparateur est indiscernable d'un mot ordinaire (faux positifs en rafale) ; au-delà
# de _GLUED_MAX_LEN, le coût (n * fenêtre empreintes HMAC) n'est plus raisonnable.
_GLUED_MIN_LEN = 6
_GLUED_MAX_LEN = 64


def _fingerprint_candidates(
    text: str, token_split_re: re.Pattern[str], *, glued_scan: bool
) -> Iterator[str]:
    """Chaînes de ``text`` dont l'empreinte est comparée à celles du vault.

    Toujours : les tokens issus de ``token_split_re``. Si ``glued_scan`` : aussi toute
    sous-chaîne de ``_GLUED_MIN_LEN`` à ``_GLUED_MAX_LEN`` caractères, ce qui attrape une valeur
    contenant elle-même de la ponctuation (``acme-internal``, que ``\\W+`` découpe) ou collée à
    d'autres caractères de mot (``abcacme-internal``).
    """
    for token in token_split_re.split(text):
        if token:
            yield token
    if glued_scan:
        size = len(text)
        for start in range(size):
            for end in range(start + _GLUED_MIN_LEN, min(size, start + _GLUED_MAX_LEN) + 1):
                yield text[start:end]


def _scan_real_values(
    text: str,
    vault: PrivacyVault,
    *,
    token_split_re: re.Pattern[str],
    reject_placeholders: bool,
    glued_scan: bool = False,
) -> list[str]:
    """Socle commun des gardes anti-fuite : raisons de rejet de ``text`` (vide = sûr).

    Checks :
    1. (si ``reject_placeholders``) aucun placeholder (<CATEGORY>_<NNN>) ne doit subsister
    2. aucune valeur connue du vault (via fingerprints) parmi les candidats de
       ``_fingerprint_candidates``
    3. aucune détection par detect() (IPs, emails, URLs, etc.)
    4. aucune IP littérale
    """
    reasons: list[str] = []

    if reject_placeholders and PLACEHOLDER_ANY_RE.search(text):
        reasons.append("contains placeholder tokens")

    fingerprints = vault.known_fingerprints()
    if fingerprints:  # vault vide : rien à comparer, on évite des milliers de HMAC
        for word in _fingerprint_candidates(text, token_split_re, glued_scan=glued_scan):
            if vault.fingerprint(word) in fingerprints:
                reasons.append(f"contains known vault value: {word[:8]}...")
                break

    for d in detect(text):
        reasons.append(f"detect() found {d.category}: {d.value[:16]}...")
        break

    if _IP_RE.search(text):
        reasons.append("contains IP address")

    return reasons


def verify_lesson(lesson: Lesson, vault: PrivacyVault) -> list[str]:
    """Vérifie qu'une leçon candidate est sûre pour la mémoire longue.

    Retourne une liste de raisons de rejet (vide = OK). Les placeholders sont interdits
    en mémoire longue ; voir ``_scan_real_values`` pour le détail des checks.
    """
    text = f"{lesson.context_class} {lesson.weakness} {lesson.technique} {lesson.insight}"
    return _scan_real_values(text, vault, token_split_re=_WHITESPACE_RE, reject_placeholders=True)


def verify_fact_text(text: str, vault: PrivacyVault) -> list[str]:
    """Vérifie que le texte d'un fact (mémoire de travail) ne porte aucune valeur réelle.

    Retourne une liste de raisons de rejet (vide = sûr). Contrairement à ``verify_lesson``,
    un placeholder résiduel (ex. ``HOST_INTERNAL_001``) est LÉGITIME dans un fact : seules
    les valeurs réelles sont rejetées. Les tokens sont isolés aux frontières ``\\W+`` ; en plus,
    toute sous-chaîne de ``_GLUED_MIN_LEN`` à ``_GLUED_MAX_LEN`` caractères est comparée aux
    empreintes du vault, car ``\\W+`` seul coupe un secret contenant de la ponctuation
    (``user=acme-internal`` -> ``acme``, ``internal``) et ne sépare pas un secret collé à des
    lettres.

    Résiduel accepté : un secret à la fois non détectable par ``detect()`` ET hors de la
    fenêtre (plus court que ``_GLUED_MIN_LEN`` ou plus long que ``_GLUED_MAX_LEN``) ET collé
    SANS séparateur à d'autres caractères ne peut pas être isolé. Garantie primaire : le modèle
    n'émet que des placeholders ; cette garde est une défense en profondeur.
    """
    return _scan_real_values(
        text, vault, token_split_re=_NON_WORD_RE, reject_placeholders=False, glued_scan=True
    )


def is_safe(lesson: Lesson, vault: PrivacyVault) -> bool:
    """Raccourci : True si la leçon passe la vérification."""
    return len(verify_lesson(lesson, vault)) == 0
