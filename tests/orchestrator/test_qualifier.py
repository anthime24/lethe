# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests de la qualification des findings."""

import pytest

from lethe.orchestrator.qualifier import (
    Finding,
    FindingStatus,
    Severity,
    qualify,
)


class TestQualify:
    def test_no_evidence_downgrades_to_unconfirmed_info(self):
        """Sans evidence → UNCONFIRMED, severity INFO."""
        result = qualify({
            "title": "Open port 80",
            "status": "confirmed",
            "severity": "high",
            "technique": "nmap scan",
            "evidence": "",
            "target": "IP_PRIVATE_001",
        })
        assert result.status == FindingStatus.UNCONFIRMED
        assert result.severity == Severity.INFO

    def test_http_200_only_is_unconfirmed_low(self):
        """HTTP 200 seul (route SPA) → UNCONFIRMED, severity ≤ LOW."""
        result = qualify({
            "title": "Admin panel found",
            "status": "confirmed",
            "severity": "high",
            "technique": "directory brute force",
            "evidence": "GET /admin HTTP/1.1\nHTTP/1.1 200 OK",
            "target": "URL_001",
        })
        assert result.status == FindingStatus.UNCONFIRMED
        assert result.severity in (Severity.LOW, Severity.INFO)

    def test_confirmed_with_differential(self):
        """Requête + réponse différentielle → CONFIRMED conservé."""
        result = qualify({
            "title": "SQL injection in search",
            "status": "confirmed",
            "severity": "high",
            "technique": "boolean blind SQL injection",
            "evidence": (
                "GET /search?q=test' AND 1=1-- → 200, length=5432\n"
                "GET /search?q=test' AND 1=2-- → 200, length=1234"
            ),
            "target": "URL_001",
        })
        assert result.status == FindingStatus.CONFIRMED

    def test_exploited_with_extraction(self):
        """Données extraites → EXPLOITED conservé."""
        result = qualify({
            "title": "SQL injection data extraction",
            "status": "exploited",
            "severity": "critical",
            "technique": "UNION SQL injection",
            "evidence": (
                "GET /search?q=' UNION SELECT username,password FROM users--\n"
                "Response: USER_001:CRED_001, USER_002:CRED_002"
            ),
            "target": "URL_001",
        })
        assert result.status == FindingStatus.EXPLOITED

    def test_exploited_without_extraction_downgrades_to_confirmed(self):
        """EXPLOITED sans donnée extraite → rétrogradé en CONFIRMED."""
        result = qualify({
            "title": "Possible RCE",
            "status": "exploited",
            "severity": "critical",
            "technique": "command injection",
            "evidence": "GET /api?cmd=test → HTTP 500",
            "target": "URL_001",
        })
        assert result.status in (FindingStatus.CONFIRMED, FindingStatus.UNCONFIRMED)

    def test_confirmed_without_request_downgrades(self):
        """CONFIRMED sans requête → rétrogradé en UNCONFIRMED."""
        result = qualify({
            "title": "Outdated jQuery",
            "status": "confirmed",
            "severity": "medium",
            "technique": "version detection",
            "evidence": "jQuery 1.12.4 detected",
            "target": "URL_001",
        })
        assert result.status == FindingStatus.UNCONFIRMED

    def test_unconfirmed_capped_at_medium(self):
        """UNCONFIRMED → sévérité plafonnée à MEDIUM."""
        result = qualify({
            "title": "Missing security header",
            "status": "unconfirmed",
            "severity": "critical",
            "technique": "header analysis",
            "evidence": "X-Frame-Options header missing",
            "target": "URL_001",
        })
        assert result.status == FindingStatus.UNCONFIRMED
        assert result.severity in (Severity.MEDIUM, Severity.LOW, Severity.INFO)

    def test_confirmed_without_extraction_capped_at_high(self):
        """CONFIRMED sans extraction → sévérité plafonnée à HIGH."""
        result = qualify({
            "title": "Reflected XSS",
            "status": "confirmed",
            "severity": "critical",
            "technique": "XSS test",
            "evidence": (
                "GET /search?q=<script>alert(1)</script> → payload reflected\n"
                "GET /search?q=normal → no reflection"
            ),
            "target": "URL_001",
        })
        assert result.severity in (Severity.HIGH, Severity.MEDIUM, Severity.LOW)

    def test_all_fields_preserved(self):
        """Les champs qui ne sont pas rétrogradés sont conservés."""
        result = qualify({
            "title": "SQLi in login",
            "status": "exploited",
            "severity": "critical",
            "technique": "SQL injection",
            "evidence": "extracted: USER_001:CRED_001",
            "target": "URL_001",
            "remediation": "parameterize queries",
        })
        assert result.title == "SQLi in login"
        assert result.technique == "SQL injection"
        assert result.target == "URL_001"
        assert result.remediation == "parameterize queries"
