# SPDX-License-Identifier: Apache-2.0
"""Boucle d'orchestration : le modèle choisit les outils, l'orchestrateur exécute."""

from __future__ import annotations

from dataclasses import dataclass, field

from lethe.orchestrator.qualifier import Finding


@dataclass
class CampaignState:
    """État d'une campagne en cours."""

    scope: list[str]
    target_description: str
    findings: list[Finding] = field(default_factory=list)
    tool_history: list[dict] = field(default_factory=list)
    current_phase: str = "recon"
    max_iterations: int = 50
    iteration: int = 0
    lessons: list[dict] = field(default_factory=list)


class Orchestrator:
    """Boucle modèle ↔ MCP.

    Le modèle reçoit le prompt du rôle, la méthodologie, l'état, les outils,
    et les leçons de mémoire longue. Il répond avec un tool_use, un finding,
    un changement de phase, ou un signal d'arrêt.
    """

    def __init__(
        self,
        model: object,  # ModelClient (Tâche 6)
        mcp: object,  # McpServer (Tâche 5)
        state: CampaignState,
        context_budget: int = 24000,
    ) -> None:
        self._model = model
        self._mcp = mcp
        self.state = state
        self._context_budget = context_budget

    def run_phase(self, role_name: str) -> list[Finding]:
        """Exécute une phase complète (recon, scan, exploit...).

        Boucle :
        1. Construire le contexte (rôle + état + historique résumé + leçons)
        2. model.complete(messages, tools=mcp.list_tools())
        3. tool_use → mcp.run_tool() → historique
        4. finding → qualify() → state.findings
        5. phase_complete ou stop → retourner
        6. iteration >= max_iterations → kill-switch
        """
        # TODO: implémenter
        raise NotImplementedError

    def run_campaign(self) -> list[Finding]:
        """Toutes les phases : recon → scan → exploit → post."""
        # TODO: implémenter
        # Pour chaque phase, charger le rôle et appeler run_phase
        raise NotImplementedError

    def inject_lessons(self, lessons: list[dict]) -> None:
        """Injecte des leçons dé-identifiées dans le contexte."""
        self.state.lessons.extend(lessons)
