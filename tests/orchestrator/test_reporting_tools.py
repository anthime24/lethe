# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reporting-as-a-tool : le modèle rapporte findings/facts via l'interface de tool-calling.

Root cause corrigée ici : dans ``run_phase``, un appel d'outil STRUCTURÉ (``response.tool_use``)
court-circuite le contenu texte de la réponse. Un modèle agentique qui pilote les outils par ce
canal ne pouvait donc JAMAIS émettre un finding, puisque findings/facts n'étaient reconnus qu'en
contenu texte. ``report_finding`` / ``record_fact`` exposent le reporting comme de vrais outils :
le modèle rapporte par le même canal qu'il maîtrise déjà. Le parse du contenu JSON reste en secours.
"""

from lethe.gateway.vault import PrivacyVault
from lethe.orchestrator.loop import (
    MAX_CONSECUTIVE_FACTS,
    NOTE_SPAM_CORRECTION,
    RECORD_FACT_TOOL,
    REPORT_FINDING_TOOL,
    REPORTING_TOOL_SCHEMAS,
    TOOL_USE_CONTRACT,
    Orchestrator,
)
from tests.orchestrator.test_loop_facts import _Mcp, _Response, _orch_empty, _state


class _StructuredModel:
    """Rejoue des ``_Response`` (canal structuré ``tool_use`` et/ou contenu) ; garde les ``tools`` reçus."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.calls: list = []
        self.tools_seen: list = []

    def complete(self, messages, tools=None):
        self.calls.append(messages)
        self.tools_seen.append(tools)
        if self._responses:
            return self._responses.pop(0)
        return _Response(stop_reason="stop")


def _orch_structured(responses):
    return Orchestrator(_StructuredModel(responses), _Mcp(), _state(), vault=PrivacyVault("t"))


# --- Le cœur : un finding émis par le canal STRUCTURÉ est bien enregistré -----------------------


def test_report_finding_via_structured_tool_use_produces_a_finding():
    orch = _orch_structured(
        [
            _Response(
                tool_use={
                    "name": REPORT_FINDING_TOOL,
                    "args": {"title": "SQLi sur q", "evidence": "boolean-based blind, differential 200/500"},
                }
            ),
            _Response(content="PHASE_COMPLETE"),
        ]
    )
    orch.state.content_discovery_done = True  # G2 hors sujet ici
    findings = orch.run_phase("web")
    assert len(findings) == 1
    assert findings[0].title == "SQLi sur q"
    assert len(orch.state.findings) == 1


def test_report_finding_tool_does_not_hit_the_toolbox():
    orch = _orch_empty()
    calls: list = []
    orch._mcp.run_tool = lambda n, a: calls.append((n, a)) or {"output": "", "exit_code": 0}
    orch._execute_tool(REPORT_FINDING_TOOL, {"title": "T", "evidence": "evidence"})
    assert calls == []  # jamais exécuté dans la toolbox
    assert orch.state.tool_history == []  # ce n'est pas une exécution d'outil
    assert len(orch.state.findings) == 1


def test_record_fact_tool_adds_to_graph():
    orch = _orch_empty()
    orch._execute_tool(RECORD_FACT_TOOL, {"kind": "service", "data": {"host": "HOST_INTERNAL_001"}})
    assert len(orch.graph.facts()) == 1


def test_record_fact_tool_respects_note_spam_cap():
    orch = _orch_empty()
    for i in range(MAX_CONSECUTIVE_FACTS + 1):
        orch._execute_tool(RECORD_FACT_TOOL, {"kind": "note", "data": {"n": str(i)}})
    assert any(NOTE_SPAM_CORRECTION in c for c in orch.state.corrections)
    assert len(orch.graph.facts()) == MAX_CONSECUTIVE_FACTS  # le fact en trop n'est pas ajouté


def test_report_finding_tool_does_not_open_g2_gate():
    orch = _orch_empty()
    orch._execute_tool(REPORT_FINDING_TOOL, {"title": "T", "evidence": "e"})
    assert orch.state.content_discovery_done is False


def test_report_finding_resets_consecutive_facts():
    orch = _orch_empty()
    orch.state.consecutive_facts = 2
    orch._execute_tool(REPORT_FINDING_TOOL, {"title": "T", "evidence": "e"})
    assert orch.state.consecutive_facts == 0


# --- Les outils de reporting sont offerts au modèle + annoncés dans le contrat ------------------


def test_reporting_tools_are_offered_to_the_model():
    orch = _orch_structured([_Response(content="STOP")])
    orch.state.content_discovery_done = True
    orch.run_phase("web")
    names = {t["name"] for t in orch._model.tools_seen[0]}
    assert REPORT_FINDING_TOOL in names
    assert RECORD_FACT_TOOL in names
    assert "nmap" in names  # les outils de la toolbox restent présents


def test_reporting_tool_schemas_shape():
    names = {t["name"] for t in REPORTING_TOOL_SCHEMAS}
    assert names == {REPORT_FINDING_TOOL, RECORD_FACT_TOOL}
    for t in REPORTING_TOOL_SCHEMAS:
        assert t["parameters"]["type"] == "object"


def test_contract_points_to_reporting_tools():
    assert REPORT_FINDING_TOOL in TOOL_USE_CONTRACT
    assert RECORD_FACT_TOOL in TOOL_USE_CONTRACT


# --- Secours : le canal contenu texte reste fonctionnel ----------------------------------------


def test_content_json_finding_fallback_still_works():
    orch = _orch_structured(
        [
            _Response(content='{"title": "XSS", "evidence": "reflected, differential"}'),
            _Response(content="PHASE_COMPLETE"),
        ]
    )
    orch.state.content_discovery_done = True
    findings = orch.run_phase("web")
    assert len(findings) == 1
    assert findings[0].title == "XSS"


def test_record_fact_via_text_tool_call_path():
    call = '{"name": "record_fact", "arguments": {"kind": "service", "data": {"host": "HOST_INTERNAL_001"}}}'
    orch = _orch_structured([_Response(content=call), _Response(content="STOP")])
    orch.state.content_discovery_done = True
    orch.run_phase("web")
    assert len(orch.graph.facts()) == 1
