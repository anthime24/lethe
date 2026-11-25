# SPDX-License-Identifier: Apache-2.0
"""Émission d'événements d'observabilité par l'orchestrateur (``Orchestrator.run_phase``).

Modèle et MCP scriptés, ``RecordingObserver`` en sink : aucun accès réseau. On vérifie la séquence
d'événements, la distinction des raisons de fin de phase (``phase_end.reason``) et que chaque
``data`` reste JSON-plain (le sink JSONL fait ``json.dumps`` sans ``default=str``).
"""

import json

from lethe.observability.observer import RecordingObserver
from lethe.orchestrator.loop import CampaignState, Orchestrator

# --- Doubles -----------------------------------------------------------------------------------


class _Response:
    def __init__(self, content="", tool_use=None, stop_reason="end_turn"):
        self.content = content
        self.tool_use = tool_use
        self.stop_reason = stop_reason


class _ScriptedModel:
    """Rejoue une séquence : un ``dict`` est un appel d'outil, une ``str`` un contenu texte."""

    def __init__(self, script):
        self._script = list(script)

    def complete(self, messages, tools=None):
        if self._script:
            step = self._script.pop(0)
            if isinstance(step, dict):
                return _Response(tool_use=step)
            return _Response(content=step)
        return _Response(stop_reason="stop")


class _ScriptedMcp:
    def __init__(self, output="[mock output]", **extra):
        self._output = output
        self._extra = extra
        self.calls: list[tuple[str, dict]] = []

    def list_tools(self):
        return [{"name": "httpx", "description": "probe", "parameters": {"type": "object"}}]

    def run_tool(self, name, args):
        self.calls.append((name, args))
        result = {
            "output": self._output,
            "exit_code": 0,
            "timed_out": False,
            "withheld": [],
            "error": None,
        }
        result.update(self._extra)
        return result


def _tool(name, args):
    return {"name": name, "args": args}


def _orch(observer, model_script, max_iter=50, mcp=None):
    state = CampaignState(
        scope=["URL_001"], target_description="test", max_iterations=max_iter
    )
    return Orchestrator(
        _ScriptedModel(model_script), mcp or _ScriptedMcp(), state, observer=observer
    )


def _kinds(obs):
    return [e.kind for e in obs.events]


def _last(obs, kind):
    return [e for e in obs.events if e.kind == kind][-1]


# --- Séquence ----------------------------------------------------------------------------------


def test_emits_phase_tool_and_phase_end_sequence():
    obs = RecordingObserver()
    orch = _orch(obs, [_tool("httpx", {"target": "URL_001"}), "PHASE_COMPLETE"])
    orch.run_phase("web")
    kinds = _kinds(obs)
    assert kinds[0] == "phase_start"
    assert "tool_call" in kinds and "tool_result" in kinds and kinds[-1] == "phase_end"


def test_tool_call_precedes_tool_result_with_expected_data():
    obs = RecordingObserver()
    orch = _orch(
        obs,
        [_tool("httpx", {"target": "URL_001"}), "PHASE_COMPLETE"],
        mcp=_ScriptedMcp(output="HTTP/1.1 200 OK", exit_code=3, timed_out=True, withheld=["URL_009"]),
    )
    orch.run_phase("web")
    assert _kinds(obs) == ["phase_start", "tool_call", "tool_result", "phase_end"]
    call, result = obs.events[1], obs.events[2]
    assert call.data == {"tool": "httpx", "args": {"target": "URL_001"}}
    assert result.data == {
        "tool": "httpx",
        "exit_code": 3,
        "timed_out": True,
        "withheld": ["URL_009"],
        "output_snippet": "HTTP/1.1 200 OK",
    }
    # Chaque événement porte la phase du rôle et l'itération courante.
    assert {e.phase for e in obs.events} == {orch.state.current_phase}
    assert call.iteration == result.iteration == 1


def test_tool_result_snippet_is_truncated_and_from_sanitized_output():
    obs = RecordingObserver()
    long_output = "URL_001 " + "x" * 500  # sortie déjà en placeholders, plus longue que 200 c.
    orch = _orch(
        obs,
        [_tool("httpx", {"target": "URL_001"}), "PHASE_COMPLETE"],
        mcp=_ScriptedMcp(output=long_output),
    )
    orch.run_phase("web")
    snippet = _last(obs, "tool_result").data["output_snippet"]
    assert len(snippet) <= 200
    assert snippet == long_output[:200]


def test_tool_result_tolerates_minimal_mcp_result():
    """Un résultat MCP sans timed_out/withheld ne fait pas planter l'émission."""

    class _Bare:
        def list_tools(self):
            return []

        def run_tool(self, name, args):
            return {"output": "ok", "exit_code": 0}

    obs = RecordingObserver()
    state = CampaignState(scope=["URL_001"], target_description="t")
    orch = Orchestrator(
        _ScriptedModel([_tool("httpx", {"target": "URL_001"}), "PHASE_COMPLETE"]),
        _Bare(),
        state,
        observer=obs,
    )
    orch.run_phase("web")
    data = _last(obs, "tool_result").data
    assert data["timed_out"] is False and data["withheld"] == []


# --- phase_end.reason --------------------------------------------------------------------------


def test_phase_end_reason_unparsed_carries_snippet():
    obs = RecordingObserver()
    orch = _orch(obs, ["je réfléchis à la cible..."])
    orch.run_phase("web")
    pe = _last(obs, "phase_end")
    assert pe.data["reason"] == "unparsed_content" and "réfléchis" in pe.data["snippet"]


def test_phase_end_unparsed_snippet_is_truncated():
    obs = RecordingObserver()
    orch = _orch(obs, ["a" * 1000])
    orch.run_phase("web")
    assert len(_last(obs, "phase_end").data["snippet"]) == 200


def test_phase_end_carries_counts_and_phase_via_event():
    obs = RecordingObserver()
    orch = _orch(obs, ["PHASE_COMPLETE"])
    orch.run_phase("web")
    pe = _last(obs, "phase_end")
    assert pe.phase == orch.state.current_phase  # la phase vit sur l'Event, pas dans data
    assert pe.data == {"findings": 0, "facts": 0, "reason": "phase_complete"}


def test_phase_end_reason_max_iterations():
    obs = RecordingObserver()
    orch = _orch(obs, [_tool("httpx", {"target": "URL_001"})] * 10, max_iter=2)
    orch.run_phase("web")
    pe = _last(obs, "phase_end")
    assert pe.data["reason"] == "max_iterations"
    assert "snippet" not in pe.data
    assert _kinds(obs).count("tool_call") == 2


def test_phase_end_reason_phase_complete():
    obs = RecordingObserver()
    orch = _orch(obs, ["Tout est dit. PHASE_COMPLETE"])
    orch.run_phase("web")
    pe = _last(obs, "phase_end")
    assert pe.data["reason"] == "phase_complete"
    assert "snippet" not in pe.data


def test_phase_end_reason_stop():
    obs = RecordingObserver()
    orch = _orch(obs, ["STOP"])
    orch.run_phase("web")
    pe = _last(obs, "phase_end")
    assert pe.data["reason"] == "stop"
    assert "snippet" not in pe.data


def test_stop_signal_is_word_bounded():
    """``STOPPED`` / ``NONSTOP`` ne sont pas un signal STOP : contenu non parsé."""
    obs = RecordingObserver()
    orch = _orch(obs, ["we STOPPED nothing, NONSTOP chatter"])
    orch.run_phase("web")
    assert _last(obs, "phase_end").data["reason"] == "unparsed_content"


def test_unparsed_content_still_ends_phase():
    """Le comportement de terminaison est inchangé : tout texte non parsé clôt la phase."""
    obs = RecordingObserver()
    orch = _orch(obs, ["bla", _tool("httpx", {"target": "URL_001"})])
    orch.run_phase("web")
    assert "tool_call" not in _kinds(obs)
    assert _kinds(obs).count("phase_end") == 1


# --- finding / fact ----------------------------------------------------------------------------


def test_finding_event_carries_string_status_and_severity():
    obs = RecordingObserver()
    finding_json = json.dumps(
        {
            "title": "Reflected XSS",
            "evidence": "GET /search?q=payload HTTP/1.1 -> payload reflected",
            "status": "confirmed",
            "severity": "high",
        }
    )
    orch = _orch(obs, [finding_json, "PHASE_COMPLETE"])
    findings = orch.run_phase("web")
    assert len(findings) == 1
    ev = [e for e in obs.events if e.kind == "finding"]
    assert len(ev) == 1
    assert ev[0].data == {
        "title": "Reflected XSS",
        "status": findings[0].status.value,
        "severity": findings[0].severity.value,
    }
    assert type(ev[0].data["status"]) is str and type(ev[0].data["severity"]) is str
    assert _last(obs, "phase_end").data["findings"] == 1


def test_fact_event_uses_fact_kind_not_kind():
    obs = RecordingObserver()
    fact_json = json.dumps({"kind": "host", "data": {"name": "URL_001"}})
    orch = _orch(obs, [fact_json, "PHASE_COMPLETE"])
    orch.run_phase("web")  # ne lève pas (``kind`` serait une collision avec Event.now)
    ev = [e for e in obs.events if e.kind == "fact"]
    assert len(ev) == 1
    stored = orch.graph.facts()[0]
    assert ev[0].data == {"fact_kind": stored.kind, "id": stored.id}
    assert "kind" not in ev[0].data
    assert _last(obs, "phase_end").data["facts"] == 1


def test_rejected_fact_emits_the_stored_note():
    """L'événement décrit ce que ``graph.add`` a retourné (ici la note de rejet), pas le brouillon."""
    obs = RecordingObserver()
    fact_json = json.dumps({"kind": "host", "data": {}})  # vide -> note de rejet
    orch = _orch(obs, [fact_json, "PHASE_COMPLETE"])
    orch.run_phase("web")
    ev = [e for e in obs.events if e.kind == "fact"][0]
    stored = orch.graph.facts()[0]
    assert ev.data == {"fact_kind": stored.kind, "id": stored.id} and stored.kind == "note"


def test_all_event_data_is_json_serializable():
    obs = RecordingObserver()
    finding_json = json.dumps(
        {"title": "T", "evidence": "GET / HTTP/1.1 payload reflected", "status": "confirmed",
         "severity": "high"}
    )
    fact_json = json.dumps({"kind": "service", "data": {"port": "80"}})
    orch = _orch(
        obs,
        [_tool("httpx", {"target": "URL_001"}), finding_json, fact_json, "blabla"],
    )
    orch.run_phase("web")
    assert {"phase_start", "tool_call", "tool_result", "finding", "fact", "phase_end"} <= set(
        _kinds(obs)
    )
    for e in obs.events:
        json.dumps(e.as_dict())  # pas de default=str : doit passer tel quel


# --- Sans observateur --------------------------------------------------------------------------


def test_no_observer_emits_nothing_and_runs(capsys):
    orch = _orch(observer=None, model_script=["PHASE_COMPLETE"])
    orch.run_phase("web")  # ne lève pas
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_run_campaign_still_works_with_observer():
    obs = RecordingObserver()
    orch = _orch(obs, ["PHASE_COMPLETE"])
    assert orch.run_campaign() == []
    assert _kinds(obs)[0] == "phase_start" and _kinds(obs)[-1] == "phase_end"
