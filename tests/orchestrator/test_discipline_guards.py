# SPDX-License-Identifier: AGPL-3.0-or-later
"""Garde-fous de discipline de l'orchestrateur : canal de correction.

``CampaignState.corrections`` est la file des messages correctifs que les gardes poussent vers le
prompt du modèle. ``_build_messages`` (lecture seule) les injecte comme messages user juste avant
le contrat d'usage des outils ; ``run_phase`` les consomme (vide la file) une fois le prompt bâti,
pour qu'une correction ne soit servie qu'une seule fois.
"""

from lethe.observability.observer import RecordingObserver
from lethe.orchestrator.loop import TOOL_USE_CONTRACT
from tests.orchestrator.test_loop_facts import (
    _orch_empty,
    _orch_with_scripted_model,
    _web_role,
)


def test_pending_correction_is_injected_as_user_before_contract():
    orch = _orch_empty()
    orch.state.corrections.append("CORRECTION_MARKER")
    msgs = orch._build_messages(_web_role())
    contents = [m["content"] for m in msgs]
    assert any("CORRECTION_MARKER" in c for c in contents)
    # la correction précède le contrat, et le contrat reste le dernier bloc
    idx_corr = next(i for i, c in enumerate(contents) if "CORRECTION_MARKER" in c)
    assert msgs[-1]["content"].endswith(TOOL_USE_CONTRACT)
    assert idx_corr <= len(msgs) - 1
    # alternance des rôles préservée
    roles = [m["role"] for m in msgs]
    assert all(a != b for a, b in zip(roles, roles[1:])), roles


def test_corrections_cleared_after_build_in_run_phase():
    # un modèle qui termine tout de suite ; on vérifie que corrections est vidé après le 1er build
    orch = _orch_with_scripted_model(["PHASE_COMPLETE"])
    orch.state.corrections.append("X")
    orch.run_phase("web")
    assert orch.state.corrections == []


# --- G1 : anti-doublon d'appels d'outils -------------------------------------------------------


def test_duplicate_tool_call_is_not_re_executed_and_pushes_correction():
    orch = _orch_empty()
    orch._execute_tool("whatweb", {"target": "URL_001"})
    orch._execute_tool("whatweb", {"target": "URL_001"})  # doublon
    # un seul passage réel dans l'historique
    assert len(orch.state.tool_history) == 1
    # une correction a été poussée pour le doublon
    assert any("double" in c.lower() or "déjà" in c.lower() for c in orch.state.corrections)


def test_duplicate_is_traced_as_withheld_and_does_not_reach_the_mcp():
    orch = _orch_empty()
    calls: list[tuple] = []
    real_run_tool = orch._mcp.run_tool
    orch._mcp.run_tool = lambda name, args: (calls.append((name, args)), real_run_tool(name, args))[1]
    obs = RecordingObserver()
    orch._observer = obs
    orch._execute_tool("whatweb", {"target": "URL_001"})
    orch._execute_tool("whatweb", {"target": "URL_001"})
    assert len(calls) == 1  # le doublon n'atteint jamais le MCP
    tool_calls = [e for e in obs.events if e.kind == "tool_call"]
    assert len(tool_calls) == 2
    assert "withheld" not in tool_calls[0].data
    assert tool_calls[1].data["withheld"] == ["duplicate"]
    # un seul tool_result : le doublon n'a pas été exécuté
    assert len([e for e in obs.events if e.kind == "tool_result"]) == 1


def test_same_tool_with_different_args_is_not_a_duplicate():
    orch = _orch_empty()
    orch._execute_tool("whatweb", {"target": "URL_001"})
    orch._execute_tool("whatweb", {"target": "URL_002"})
    orch._execute_tool("nmap", {"target": "URL_001"})
    assert len(orch.state.tool_history) == 3
    assert orch.state.corrections == []


def test_signature_ignores_argument_key_order():
    orch = _orch_empty()
    orch._execute_tool("ffuf", {"url": "URL_001", "path": "PATH_001"})
    orch._execute_tool("ffuf", {"path": "PATH_001", "url": "URL_001"})
    assert len(orch.state.tool_history) == 1
    assert len(orch.state.corrections) == 1


def test_duplicate_correction_is_served_to_the_model_on_the_next_turn():
    # chemin run_phase : appel texte répété -> la correction est injectée au tour suivant
    call = '{"name": "whatweb", "arguments": {"target": "URL_001"}}'
    orch = _orch_with_scripted_model([call, call, "STOP"])
    orch.run_phase("web")
    assert len(orch.state.tool_history) == 1
    model_calls = orch._model.calls
    assert len(model_calls) == 3
    # la correction est poussée après le 2e appel, donc visible au 3e tour seulement
    assert not any("doublon" in m["content"] for m in model_calls[1])
    assert any("doublon" in m["content"] for m in model_calls[2])
    assert orch.state.corrections == []  # consommée au tour suivant
