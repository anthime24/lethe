# SPDX-License-Identifier: AGPL-3.0-or-later
"""Génération du rapport — SEUL endroit où les valeurs sont réhydratées pour l'humain."""

from __future__ import annotations

from datetime import datetime, timezone

from lethe.campaign import CampaignResult
from lethe.gateway.vault import PrivacyVault
from lethe.orchestrator.qualifier import Finding, FindingStatus, Severity


def _rehydrate_field(text: str, vault: PrivacyVault) -> str:
    """Réhydrate tous les placeholders d'un champ."""
    import re
    from lethe.gateway.tokenizer import PLACEHOLDER_ANY_RE

    def _replace(m: re.Match) -> str:
        resolved = vault.rehydrate(m.group(), allow_secret=True)
        return resolved if resolved is not None else m.group()

    return PLACEHOLDER_ANY_RE.sub(_replace, text)


def build_report(result: CampaignResult, vault: PrivacyVault) -> str:
    """Construit un rapport Markdown pour l'humain.

    Contient les VRAIES VALEURS. N'est JAMAIS passé au modèle.
    """
    lines: list[str] = []
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines.append("# Rapport de pentest — Léthé")
    lines.append("")
    lines.append("## Résumé")
    lines.append(f"- **Date** : {now}")
    lines.append(f"- **Durée** : {result.duration_seconds:.0f}s")

    by_severity: dict[Severity, int] = {}
    by_status: dict[FindingStatus, int] = {}
    for f in result.findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_status[f.status] = by_status.get(f.status, 0) + 1

    lines.append(f"- **Findings** : {len(result.findings)} total")
    for sev in Severity:
        count = by_severity.get(sev, 0)
        if count:
            lines.append(f"  - {sev.value}: {count}")

    lines.append(f"- **Leçons capitalisées** : {result.lessons_distilled}")
    if result.lessons_rejected:
        lines.append(f"- **Leçons rejetées (anti-fuite)** : {result.lessons_rejected}")
    lines.append("")

    lines.append("## Findings")
    lines.append("")

    for i, finding in enumerate(result.findings, 1):
        title = _rehydrate_field(finding.title, vault)
        target = _rehydrate_field(finding.target, vault)
        technique = _rehydrate_field(finding.technique, vault)
        evidence = _rehydrate_field(finding.evidence, vault)
        remediation = _rehydrate_field(finding.remediation, vault) if finding.remediation else ""

        lines.append(f"### {i}. {title} — {finding.severity.value} ({finding.status.value})")
        lines.append(f"**Cible** : {target}")
        lines.append(f"**Technique** : {technique}")
        lines.append("**Preuve** :")
        lines.append("```")
        lines.append(evidence)
        lines.append("```")
        if remediation:
            lines.append(f"**Remédiation** : {remediation}")
        lines.append("")
        lines.append("---")
        lines.append("")

    return "\n".join(lines)
