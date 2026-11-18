# SPDX-License-Identifier: Apache-2.0
"""Qualification des findings : discipline de preuve par impact démontré."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class FindingStatus(str, Enum):
    EXPLOITED = "exploited"
    CONFIRMED = "confirmed"
    UNCONFIRMED = "unconfirmed"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


_SEVERITY_ORDER = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@dataclass
class Finding:
    """Un finding. Tous les champs sont en forme placeholder."""

    title: str
    status: FindingStatus
    severity: Severity
    technique: str
    evidence: str
    target: str
    remediation: str = ""


def qualify(finding_draft: dict) -> Finding:
    """Applique la discipline de qualification.

    Rétrogradations :
    - Sans evidence → UNCONFIRMED, severity = INFO
    - HTTP 200 seul (pas de différentiel) → UNCONFIRMED, severity ≤ LOW
    - EXPLOITED sans donnée extraite → CONFIRMED
    - CONFIRMED sans requête dans evidence → UNCONFIRMED

    Plafonds :
    - UNCONFIRMED : max MEDIUM
    - CONFIRMED sans extraction : max HIGH
    """
    # TODO: implémenter la logique de qualification
    # 1. Extraire les champs du dict
    # 2. Appliquer les rétrogradations
    # 3. Appliquer les plafonds de sévérité
    # 4. Retourner un Finding
    raise NotImplementedError
