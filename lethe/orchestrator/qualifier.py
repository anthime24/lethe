# SPDX-License-Identifier: AGPL-3.0-or-later
"""Qualification des findings : discipline de preuve par impact démontré."""

from __future__ import annotations

import re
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


def _cap_severity(sev: Severity, ceiling: Severity) -> Severity:
    """Cap *sev* at *ceiling*."""
    if _SEVERITY_ORDER[sev] > _SEVERITY_ORDER[ceiling]:
        return ceiling
    return sev


_EXTRACTION_MARKERS = re.compile(
    r"(extracted|dump|table|column|password|username|CRED_\d+|USER_\d+|"
    r"shell|exec|rce|command.?execution)",
    re.IGNORECASE,
)
_REQUEST_MARKERS = re.compile(
    r"(GET |POST |PUT |DELETE |HEAD |PATCH |OPTIONS |HTTP/)",
    re.IGNORECASE,
)
_DIFFERENTIAL_MARKERS = re.compile(
    r"(length\s*=\s*\d+.*length\s*=\s*\d+|→\s*\d{3}.*→\s*\d{3}|"
    r"200.*403|403.*200|200.*500|500.*200|reflected|payload)",
    re.IGNORECASE | re.DOTALL,
)
_HTTP_200_ONLY = re.compile(
    r"^[^0-9]*(?:HTTP/[\d.]+\s+)?200(?:\s+OK)?[^0-9]*$",
    re.IGNORECASE | re.MULTILINE,
)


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
    """Applique la discipline de qualification."""

    title = finding_draft.get("title", "")
    status = FindingStatus(finding_draft.get("status", "unconfirmed"))
    severity = Severity(finding_draft.get("severity", "info"))
    technique = finding_draft.get("technique", "")
    evidence = finding_draft.get("evidence", "").strip()
    target = finding_draft.get("target", "")
    remediation = finding_draft.get("remediation", "")

    has_extraction = bool(_EXTRACTION_MARKERS.search(evidence))
    has_request = bool(_REQUEST_MARKERS.search(evidence))
    has_differential = bool(_DIFFERENTIAL_MARKERS.search(evidence))

    # --- Rétrogradations ---

    # Sans evidence → UNCONFIRMED, severity = INFO
    if not evidence:
        status = FindingStatus.UNCONFIRMED
        severity = Severity.INFO
    else:
        # HTTP 200 seul (pas de différentiel) → UNCONFIRMED, severity ≤ LOW
        if _HTTP_200_ONLY.search(evidence) and not has_differential and not has_extraction:
            status = FindingStatus.UNCONFIRMED
            severity = _cap_severity(severity, Severity.LOW)

        # EXPLOITED sans donnée extraite → CONFIRMED
        if status == FindingStatus.EXPLOITED and not has_extraction:
            status = FindingStatus.CONFIRMED

        # CONFIRMED sans requête dans evidence → UNCONFIRMED
        if status == FindingStatus.CONFIRMED and not has_request:
            status = FindingStatus.UNCONFIRMED

    # --- Plafonds de sévérité ---

    if status == FindingStatus.UNCONFIRMED:
        severity = _cap_severity(severity, Severity.MEDIUM)

    if status == FindingStatus.CONFIRMED and not has_extraction:
        severity = _cap_severity(severity, Severity.HIGH)

    return Finding(
        title=title,
        status=status,
        severity=severity,
        technique=technique,
        evidence=evidence,
        target=target,
        remediation=remediation,
    )
