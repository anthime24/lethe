# SPDX-License-Identifier: AGPL-3.0-or-later
"""Garde-fous de discipline de l'orchestrateur : canal de correction.

``CampaignState.corrections`` est la file des messages correctifs que les gardes poussent vers le
prompt du modèle. ``_build_messages`` (lecture seule) les injecte comme messages user juste avant
le contrat d'usage des outils ; ``run_phase`` les consomme (vide la file) une fois le prompt bâti,
pour qu'une correction ne soit servie qu'une seule fois.
"""

import json

import pytest

from lethe.gateway.vault import PrivacyVault
from lethe.observability.observer import RecordingObserver
from lethe.orchestrator.loop import (
    CONTENT_DISCOVERY_TOOLS,
    MAX_CONSECUTIVE_FACTS,
    NOTE_SPAM_CORRECTION,
    TOOL_USE_CONTRACT,
    Orchestrator,
)
from tests.orchestrator.test_loop_facts import (
    _Mcp,
    _orch_empty,
    _orch_with_scripted_model,
    _ScriptedModel,
    _state,
    _web_role,
)


def test_pending_correction_is_injected_as_user_before_contract():
    orch = _orch_empty()
    orch.state.corrections.append("CORRECTION_MARKER")
    msgs = orch._build_messages(_web_role())
    contents = [m["content"] for m in msgs]
    assert any("CORRECTION_MARKER" in c for c in contents)
    # la correction précède le contrat dans le bloc user final (fusionné par _coalesce_same_role)
    assert msgs[-1]["content"].endswith(TOOL_USE_CONTRACT)
    assert contents[-1].index("CORRECTION_MARKER") < contents[-1].index(TOOL_USE_CONTRACT)
    # alternance des rôles préservée
    roles = [m["role"] for m in msgs]
    assert all(a != b for a, b in zip(roles, roles[1:])), roles


def test_corrections_cleared_after_build_in_run_phase():
    # un modèle qui termine tout de suite ; on vérifie que corrections est vidé après le 1er build.
    # Gate ouvert pour que PHASE_COMPLETE conclue au 1er tour (sinon le gating ré-injecte une correction).
    orch = _orch_with_scripted_model(["PHASE_COMPLETE"])
    orch.state.gate_satisfied = True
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
    orch.state.gate_satisfied = True  # G2 : ce test porte sur G1, pas sur le gating
    orch.run_phase("web")
    assert len(orch.state.tool_history) == 1
    model_calls = orch._model.calls
    assert len(model_calls) == 3
    # la correction est poussée après le 2e appel, donc visible au 3e tour seulement
    assert not any("doublon" in m["content"] for m in model_calls[1])
    assert any("doublon" in m["content"] for m in model_calls[2])
    assert orch.state.corrections == []  # consommée au tour suivant


# --- G2 : gating de phase sur la découverte de contenu ----------------------------------------

_FEROX = '{"name":"feroxbuster","arguments":{"target":"URL_001"}}'
_WHATWEB = '{"name":"whatweb","arguments":{"target":"URL_001"}}'
_GATING_MARKER = "aucune découverte de contenu"  # fragment UNIQUE à la correction (pas dans le prompt)


def test_content_discovery_tools_set():
    assert CONTENT_DISCOVERY_TOOLS == {"feroxbuster", "ffuf", "katana"}


def test_phase_complete_blocked_until_content_discovery_runs():
    # whatweb (pas découverte), puis PHASE_COMPLETE, puis feroxbuster, puis PHASE_COMPLETE
    orch = _orch_with_scripted_model([
        _WHATWEB,
        "PHASE_COMPLETE",  # doit être bloqué
        _FEROX,
        "PHASE_COMPLETE",  # doit conclure
    ])
    orch.run_phase("web")
    names = [h["call"]["name"] for h in orch.state.tool_history]
    assert "feroxbuster" in names  # la boucle a continué jusqu'à lancer ferox
    assert len(orch._model.calls) == 4
    # la correction de gating est servie au tour qui suit le blocage (3e appel), pas avant
    assert not any(_GATING_MARKER in m["content"] for m in orch._model.calls[1])
    assert any(_GATING_MARKER in m["content"] for m in orch._model.calls[2])
    # et n'est plus répétée une fois la découverte lancée
    assert not any(_GATING_MARKER in m["content"] for m in orch._model.calls[3])


def test_stop_is_gated_like_phase_complete():
    orch = _orch_with_scripted_model(["STOP", _FEROX, "STOP"])
    orch.run_phase("web")
    assert [h["call"]["name"] for h in orch.state.tool_history] == ["feroxbuster"]
    assert len(orch._model.calls) == 3


def test_healthy_campaign_still_ends_after_content_discovery():
    orch = _orch_with_scripted_model([_FEROX, "PHASE_COMPLETE"])
    orch.run_phase("web")
    assert orch.state.iteration < orch.state.max_iterations  # a fini avant le plafond
    assert orch.state.iteration == 2
    assert orch.state.corrections == []  # aucune correction de gating n'a été poussée


def test_failed_content_discovery_tool_still_opens_the_gate():
    class _McpFail(_Mcp):
        def run_tool(self, name, args):
            return {"output": "boom", "exit_code": 1}

    orch = Orchestrator(
        _ScriptedModel([_FEROX, "PHASE_COMPLETE"]), _McpFail(), _state(), vault=PrivacyVault("t")
    )
    orch.run_phase("web")
    assert orch.state.gate_satisfied is True
    assert orch.state.iteration < orch.state.max_iterations


@pytest.mark.parametrize("tool", sorted(CONTENT_DISCOVERY_TOOLS))
def test_each_content_discovery_tool_opens_the_gate(tool):
    orch = _orch_empty()
    assert orch.state.gate_satisfied is False
    orch._execute_tool(tool, {"target": "URL_001"})
    assert orch.state.gate_satisfied is True


def test_non_discovery_tool_does_not_open_the_gate():
    orch = _orch_empty()
    orch._execute_tool("whatweb", {"target": "URL_001"})
    orch._execute_tool("nmap", {"target": "URL_001"})
    assert orch.state.gate_satisfied is False


def test_duplicate_skip_path_does_not_open_the_gate():
    # le drapeau n'est posé que sur le chemin d'exécution réelle, pas sur le skip de doublon
    orch = _orch_empty()
    args = {"target": "URL_001"}
    orch.state.executed_tool_sigs.add(f"feroxbuster:{json.dumps(args, sort_keys=True)}")
    orch._execute_tool("feroxbuster", args)
    assert orch.state.tool_history == []  # non exécuté
    assert orch.state.gate_satisfied is False


def test_unparsed_content_does_not_end_phase_and_is_corrected():
    # Un contenu non parsé ne clôt PAS la phase (échappatoire fermée) : on corrige et on continue,
    # borné par max_iterations. Un modèle parti en texte libre ne s'évade plus de la boucle.
    obs = RecordingObserver()
    orch = _orch_with_scripted_model(["je ne sais pas quoi faire"])
    orch._observer = obs
    orch.state.max_iterations = 3
    orch.run_phase("web")
    assert len(orch._model.calls) == 3  # a tourné jusqu'au budget, pas sorti au 1er tour
    phase_end = [e for e in obs.events if e.kind == "phase_end"][0]
    assert phase_end.data["reason"] == "max_iterations"
    assert "snippet" not in phase_end.data


def test_gating_stays_bounded_by_max_iterations():
    # un modèle qui répète PHASE_COMPLETE sans jamais lancer de découverte est borné par le plafond
    obs = RecordingObserver()
    model = _ScriptedModel(["PHASE_COMPLETE"] * 10)
    orch = Orchestrator(model, _Mcp(), _state(max_iterations=4), vault=PrivacyVault("t"))
    orch._observer = obs
    orch.run_phase("web")
    assert len(model.calls) == 4
    assert orch.state.iteration == orch.state.max_iterations
    phase_end = [e for e in obs.events if e.kind == "phase_end"][0]
    assert phase_end.data["reason"] == "max_iterations"


# --- G3 : anti-note-spam -----------------------------------------------------------------------


def _note(tag: str) -> str:
    return '{"kind":"note","data":{"i":"%s"}}' % tag


_FINDING = '{"title":"XSS","evidence":"PLACEHOLDER_001 reflects"}'


def test_max_consecutive_facts_constant():
    assert MAX_CONSECUTIVE_FACTS == 3


def test_consecutive_facts_starts_at_zero():
    assert _state().consecutive_facts == 0


def test_facts_capped_after_max_consecutive():
    facts = [_note(str(i)) for i in range(MAX_CONSECUTIVE_FACTS + 2)]
    orch = _orch_with_scripted_model(facts + ["PHASE_COMPLETE"])
    orch.run_phase("web")
    assert len(orch.graph.facts()) == MAX_CONSECUTIVE_FACTS  # les suivants refusés
    # La correction est consommée au tour suivant : on vérifie donc ce que le modèle a reçu.
    seen = [m["content"] for call in orch._model.calls for m in call]
    assert any("outil" in c.lower() and NOTE_SPAM_CORRECTION in c for c in seen)


def test_note_spam_correction_is_pending_right_after_the_refused_fact():
    # le plafond d'itérations s'arrête sur le dernier fact refusé : la correction n'est pas consommée
    n = MAX_CONSECUTIVE_FACTS + 1
    facts = [_note(str(i)) for i in range(n)]
    orch = Orchestrator(
        _ScriptedModel(facts), _Mcp(), _state(max_iterations=n), vault=PrivacyVault("t")
    )
    orch.run_phase("web")
    assert len(orch.graph.facts()) == MAX_CONSECUTIVE_FACTS
    assert orch.state.corrections == [NOTE_SPAM_CORRECTION]
    assert "outil" in NOTE_SPAM_CORRECTION.lower()


def test_accepted_facts_do_not_push_a_correction():
    facts = [_note(str(i)) for i in range(MAX_CONSECUTIVE_FACTS)]
    orch = Orchestrator(
        _ScriptedModel(facts), _Mcp(), _state(max_iterations=MAX_CONSECUTIVE_FACTS),
        vault=PrivacyVault("t"),
    )
    orch.run_phase("web")
    assert len(orch.graph.facts()) == MAX_CONSECUTIVE_FACTS
    assert orch.state.corrections == []


def test_refused_facts_are_not_emitted_nor_stored():
    obs = RecordingObserver()
    facts = [_note(str(i)) for i in range(MAX_CONSECUTIVE_FACTS + 2)]
    orch = _orch_with_scripted_model(facts + ["PHASE_COMPLETE"])
    orch._observer = obs
    orch.run_phase("web")
    assert len([e for e in obs.events if e.kind == "fact"]) == MAX_CONSECUTIVE_FACTS
    # aucun fact refusé n'est conservé (ni comme note de rejet) : seuls les i=0..MAX-1 existent
    assert [f.data["i"] for f in orch.graph.facts()] == [str(i) for i in range(MAX_CONSECUTIVE_FACTS)]


def test_note_spam_correction_is_served_to_the_model_on_the_next_turn():
    n = MAX_CONSECUTIVE_FACTS + 1
    facts = [_note(str(i)) for i in range(n)] + ["PHASE_COMPLETE"]
    orch = _orch_with_scripted_model(facts)
    orch.run_phase("web")
    calls = orch._model.calls
    # visible seulement APRÈS le fact refusé (le (n+1)-ième appel), jamais avant
    assert not any(NOTE_SPAM_CORRECTION in m["content"] for c in calls[:n] for m in c)
    assert any(NOTE_SPAM_CORRECTION in m["content"] for m in calls[n])


def test_tool_execution_resets_the_fact_counter():
    seq = (
        [_note("a")] * MAX_CONSECUTIVE_FACTS
        + [_FEROX]
        + [_note("b"), "PHASE_COMPLETE"]
    )
    orch = _orch_with_scripted_model(seq)
    orch.run_phase("web")
    assert len(orch.graph.facts()) == MAX_CONSECUTIVE_FACTS + 1  # le dernier passe après reset


def test_execute_tool_resets_the_fact_counter():
    # chemin tool_use structuré (pas texte) : même ``_execute_tool``, même reset
    orch = _orch_empty()
    orch.state.consecutive_facts = MAX_CONSECUTIVE_FACTS
    orch._execute_tool("whatweb", {"target": "URL_001"})
    assert orch.state.consecutive_facts == 0


def test_duplicate_tool_call_does_not_reset_the_fact_counter():
    # un doublon n'est pas une action : il ne doit pas servir de passe-droit au spam de notes
    orch = _orch_empty()
    args = {"target": "URL_001"}
    orch.state.executed_tool_sigs.add(f"whatweb:{json.dumps(args, sort_keys=True)}")
    orch.state.consecutive_facts = MAX_CONSECUTIVE_FACTS
    orch._execute_tool("whatweb", args)
    assert orch.state.tool_history == []  # non exécuté
    assert orch.state.consecutive_facts == MAX_CONSECUTIVE_FACTS


def test_finding_resets_the_fact_counter():
    seq = (
        [_note("a")] * MAX_CONSECUTIVE_FACTS
        + [_FINDING]
        + [_note("b"), _FEROX, "PHASE_COMPLETE"]
    )
    orch = _orch_with_scripted_model(seq)
    orch.run_phase("web")
    assert len(orch.state.findings) == 1
    assert len(orch.graph.facts()) == MAX_CONSECUTIVE_FACTS + 1  # le fact après le finding passe


def test_facts_stay_refused_until_an_action_resets_the_counter():
    # au-delà du plafond, CHAQUE fact supplémentaire est refusé (pas seulement le premier)
    facts = [_note(str(i)) for i in range(MAX_CONSECUTIVE_FACTS + 5)]
    orch = Orchestrator(
        _ScriptedModel(facts), _Mcp(), _state(max_iterations=len(facts)), vault=PrivacyVault("t")
    )
    orch.run_phase("web")
    assert len(orch.graph.facts()) == MAX_CONSECUTIVE_FACTS
    assert orch.state.consecutive_facts == MAX_CONSECUTIVE_FACTS + 5
