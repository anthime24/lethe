# SPDX-License-Identifier: Apache-2.0
"""Boucle d'orchestration : le modèle choisit les outils, l'orchestrateur exécute."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from lethe.gateway.vault import PrivacyVault
from lethe.memory.factgraph import FactGraph
from lethe.model.context import GRAPH_RENDER_MAX_TOKENS, LOOP_OUTPUT_CHARS, LOOP_TAIL
from lethe.orchestrator.qualifier import Finding, FindingStatus, qualify
from lethe.orchestrator.roles import DEFAULT_ROLE, Role, load_role

# Mots-clés de fin de phase, bornés (\b) : « STOPPED » ou « NONSTOP » ne sont pas un signal.
_END_SIGNAL_RE = re.compile(r"\b(?:STOP|PHASE_COMPLETE)\b")

# Titre du message qui porte le rendu du FactGraph (mémoire de travail structurée).
GRAPH_HEADER = "## Mémoire de travail (faits)\n"

# Contrat d'usage des outils, ré-ajouté en DERNIER message à chaque tour : quand la fenêtre glisse
# et évince le début du prompt, ces règles survivent. Reste compact (budget : marge graphe/KB du
# préflight, cf. lethe.model.context.GRAPH_KB_MARGIN_TOKENS).
TOOL_USE_CONTRACT = (
    "Continue. Rules (valid every turn):\n"
    "- To act, call a tool through the tool-calling interface; never write a command as text.\n"
    '- To report a finding, reply with ONLY this JSON: {"title": "...", "evidence": "..."}.\n'
    '- To record a fact, reply with ONLY this JSON: {"kind": "host|service|cred|vuln|loot|flag|note", '
    '"data": {"key": "value"}} (placeholders only).\n'
    "- When the phase is finished say PHASE_COMPLETE; to abort say STOP."
)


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
    """Boucle modèle <-> MCP."""

    def __init__(
        self,
        model: object,
        mcp: object,
        state: CampaignState,
        vault: PrivacyVault | None = None,
        context_budget: int = 24000,
    ) -> None:
        self._model = model
        self._mcp = mcp
        self.state = state
        self._context_budget = context_budget
        # Garde anti-fuite des facts : sans vault fourni, un vault vide garde detect() et le scan
        # d'IP littérales (mais ne connaît aucune valeur enregistrée) au lieu de rejeter tout fact.
        self._vault = vault if vault is not None else PrivacyVault("orchestrator")
        self.graph = FactGraph()

    def _build_messages(self, role: Role) -> list[dict]:
        system = role.full_prompt
        if self.state.lessons:
            system += "\n\n## Leçons de campagnes précédentes\n"
            for lesson in self.state.lessons:
                system += f"- {json.dumps(lesson, ensure_ascii=False)}\n"

        messages: list[dict] = [{"role": "system", "content": system}]

        state_summary = (
            f"Phase: {self.state.current_phase}\n"
            f"Scope: {', '.join(self.state.scope)}\n"
            f"Target: {self.state.target_description}\n"
            f"Findings so far: {len(self.state.findings)}\n"
        )
        messages.append({"role": "user", "content": state_summary})

        # Rendu borné du graphe de faits ; rien n'est injecté tant que le graphe est vide.
        graph_view = self.graph.render(max_tokens=GRAPH_RENDER_MAX_TOKENS)
        if graph_view:
            messages.append({"role": "user", "content": GRAPH_HEADER + graph_view})

        tail = self.state.tool_history[-LOOP_TAIL:]
        for entry in tail:
            messages.append({"role": "assistant", "content": json.dumps(entry.get("call", {}))})
            messages.append({"role": "user", "content": entry.get("output", "")[:LOOP_OUTPUT_CHARS]})

        # Anti-éviction : le contrat d'usage des outils est toujours le dernier message.
        messages.append({"role": "user", "content": TOOL_USE_CONTRACT})
        return messages

    def _parse_finding(self, text: str) -> Finding | None:
        try:
            data = json.loads(text)
            if isinstance(data, dict) and "title" in data and "evidence" in data:
                return qualify(data)
        except (json.JSONDecodeError, ValueError, KeyError):
            pass
        return None

    def _parse_fact(self, text: str) -> dict | None:
        """Brouillon de fact (``{"kind", "data"}``) émis par le modèle, ou None."""
        try:
            data = json.loads(text)
        except (json.JSONDecodeError, ValueError):
            return None
        if isinstance(data, dict) and "kind" in data and "data" in data:
            return data
        return None

    def run_phase(self, role_name: str) -> list[Finding]:
        role = load_role(role_name)
        self.state.current_phase = role.phase
        phase_findings: list[Finding] = []

        while self.state.iteration < self.state.max_iterations:
            self.state.iteration += 1

            messages = self._build_messages(role)
            tools = self._mcp.list_tools()
            response = self._model.complete(messages, tools=tools)

            if hasattr(response, "tool_use") and response.tool_use:
                tool_call = response.tool_use
                tool_name = tool_call.get("name", "") if isinstance(tool_call, dict) else getattr(tool_call, "name", "")
                tool_args = tool_call.get("args", {}) if isinstance(tool_call, dict) else getattr(tool_call, "args", {})

                result = self._mcp.run_tool(tool_name, tool_args)
                self.state.tool_history.append({
                    "call": {"name": tool_name, "args": tool_args},
                    "output": result.get("output", ""),
                })
                continue

            content = getattr(response, "content", "") or ""

            # Parser D'ABORD : un serveur réel renvoie finish_reason="stop" pour toute réponse
            # texte normale, donc ``stop_reason`` ne dit rien de la fin de phase et n'est jamais lu.
            finding = self._parse_finding(content)
            if finding:
                self.state.findings.append(finding)
                phase_findings.append(finding)
                continue

            draft = self._parse_fact(content)
            if draft is not None:
                self.graph.add(draft, self._vault)  # garde puis stocke ; ne lève jamais
                continue

            # Ni finding ni fact : fin de phase. Signal explicite d'abord (STOP / PHASE_COMPLETE,
            # mots entiers) ; tout autre texte non parsable la termine aussi, et ``max_iterations``
            # borne le reste. Les deux issues sont un ``break`` : le test des signaux garde l'intention
            # lisible (et ne devient pas une sous-chaîne) si le texte libre devient un jour rejouable.
            if _END_SIGNAL_RE.search(content):
                break
            break

        return phase_findings

    def run_campaign(self) -> list[Finding]:
        all_findings: list[Finding] = []
        for phase in (DEFAULT_ROLE,):
            findings = self.run_phase(phase)
            all_findings.extend(findings)
        return all_findings

    def inject_lessons(self, lessons: list[dict]) -> None:
        self.state.lessons.extend(lessons)
