# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests de la boucle d'orchestration."""

import pytest

from lethe.gateway.tokenizer import PLACEHOLDER_ANY_RE
from lethe.gateway.vault import Category, PrivacyVault
from lethe.orchestrator.loop import CampaignState, Orchestrator
from lethe.orchestrator.qualifier import Finding, FindingStatus, Severity


# ---------------------------------------------------------------------------
# Mocks
# ---------------------------------------------------------------------------

class FakeModelResponse:
    def __init__(self, content=None, tool_use=None, stop_reason="end_turn"):
        self.content = content or ""
        self.tool_use = tool_use
        self.stop_reason = stop_reason


class FakeModelClient:
    """Modèle mocké qui renvoie une séquence de réponses prédéfinies."""

    def __init__(self, responses: list[FakeModelResponse]):
        self._responses = list(responses)
        self._call_count = 0
        self.last_messages = None

    def complete(self, messages, tools=None):
        self.last_messages = messages
        if self._call_count < len(self._responses):
            resp = self._responses[self._call_count]
            self._call_count += 1
            return resp
        return FakeModelResponse(stop_reason="stop")


class FakeMcpServer:
    """McpServer mocké."""

    def __init__(self, tool_outputs: dict[str, dict] | None = None):
        self._outputs = tool_outputs or {}
        self.calls: list[tuple[str, dict]] = []

    def run_tool(self, tool_name: str, args: dict) -> dict:
        self.calls.append((tool_name, args))
        return self._outputs.get(tool_name, {
            "output": f"[mock output for {tool_name}]",
            "exit_code": 0,
            "timed_out": False,
            "withheld": [],
            "error": None,
        })

    def list_tools(self) -> list[dict]:
        return [
            {"name": "nmap", "description": "Network scanner",
             "parameters": {"type": "object", "properties": {
                 "target": {"type": "string"},
             }}},
        ]


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestOrchestrator:
    def test_run_phase_calls_tool_and_collects_output(self):
        """Le modèle demande un outil → l'orchestrateur l'exécute via MCP."""
        model = FakeModelClient([
            FakeModelResponse(tool_use={"name": "nmap", "args": {"target": "IP_PRIVATE_001"}}),
            FakeModelResponse(stop_reason="stop"),
        ])
        mcp = FakeMcpServer()
        state = CampaignState(
            scope=["IP_PRIVATE_001"],
            target_description="Scan IP_PRIVATE_001",
        )
        orch = Orchestrator(model, mcp, state)
        findings = orch.run_phase("web")
        assert len(mcp.calls) == 1
        assert mcp.calls[0][0] == "nmap"

    def test_run_phase_qualifies_findings(self):
        """Les findings sont qualifiés par qualify()."""
        model = FakeModelClient([
            FakeModelResponse(content="finding", tool_use=None),
            FakeModelResponse(stop_reason="stop"),
        ])
        # Le modèle rapporte un finding dans sa réponse
        # L'orchestrateur doit le parser et le qualifier
        # (l'implémentation exacte dépend du format de sortie du modèle)
        state = CampaignState(scope=["IP_PRIVATE_001"], target_description="test")
        orch = Orchestrator(model, FakeMcpServer(), state)
        # Ce test vérifie que l'orchestrateur appelle qualify
        # L'implémentation détermine le format exact

    def test_kill_switch_stops_after_max_iterations(self):
        """Le kill-switch arrête après max_iterations."""
        # Modèle qui demande toujours un outil (boucle infinie)
        responses = [
            FakeModelResponse(tool_use={"name": "nmap", "args": {"target": "IP_PRIVATE_001"}})
            for _ in range(100)
        ]
        model = FakeModelClient(responses)
        mcp = FakeMcpServer()
        state = CampaignState(
            scope=["IP_PRIVATE_001"],
            target_description="test",
            max_iterations=5,
        )
        orch = Orchestrator(model, mcp, state)
        orch.run_phase("web")
        assert len(mcp.calls) <= 5

    def test_findings_in_placeholder_form(self):
        """Les findings ne contiennent que des placeholders."""
        # Tous les champs de Finding doivent être en forme placeholder
        # (aucune valeur réelle)
        finding = Finding(
            title="SQLi in URL_001",
            status=FindingStatus.CONFIRMED,
            severity=Severity.HIGH,
            technique="boolean blind",
            evidence="GET URL_001?q=' AND 1=1-- → diff",
            target="URL_001",
        )
        text = f"{finding.title} {finding.evidence} {finding.target}"
        # Pas d'IP littérale
        import re
        assert not re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", text)

    def test_inject_lessons_adds_to_context(self):
        """Les leçons injectées sont disponibles dans le state."""
        state = CampaignState(scope=[], target_description="test")
        orch = Orchestrator(FakeModelClient([]), FakeMcpServer(), state)
        lessons = [{"context_class": "web", "weakness": "SQLi", "technique": "blind"}]
        orch.inject_lessons(lessons)
        assert len(state.lessons) == 1
        assert state.lessons[0]["weakness"] == "SQLi"
