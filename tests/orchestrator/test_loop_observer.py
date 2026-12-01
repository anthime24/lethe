# SPDX-License-Identifier: AGPL-3.0-or-later
"""Émission d'événements d'observabilité par l'orchestrateur (``Orchestrator.run_phase``).

Modèle et MCP scriptés, ``RecordingObserver`` en sink : aucun accès réseau. On vérifie la séquence
d'événements, la distinction des raisons de fin de phase (``phase_end.reason``) et que chaque
``data`` reste JSON-plain (le sink JSONL fait ``json.dumps`` sans ``default=str``).
"""

import json

import pytest

from lethe.gateway.tokenizer import detect
from lethe.observability.observer import RecordingObserver
from lethe.orchestrator.loop import CampaignState, Orchestrator, _redact, _strip_reasoning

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


def _orch(observer, model_script, max_iter=50, mcp=None, discovered=False):
    # ``discovered=True`` ouvre la porte G2 (découverte de contenu faite) : pour les tests qui
    # portent sur la raison de clôture et non sur le gating.
    state = CampaignState(
        scope=["URL_001"],
        target_description="test",
        max_iterations=max_iter,
        content_discovery_done=discovered,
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


# --- Appels d'outils émis en TEXTE (modèles locaux sans tool_calls structurés) ----------------


def test_text_emitted_tool_call_is_executed():
    # Beaucoup de modèles locaux (qwen2.5-coder via Ollama) écrivent l'appel en contenu JSON.
    obs = RecordingObserver()
    mcp = _ScriptedMcp(output="URL_001 [200 OK]")
    orch = _orch(
        obs,
        ['{"name": "httpx", "arguments": {"target": "URL_001"}}', "PHASE_COMPLETE"],
        mcp=mcp,
    )
    orch.run_phase("web")
    assert mcp.calls == [("httpx", {"target": "URL_001"})]
    kinds = _kinds(obs)
    assert "tool_call" in kinds and "tool_result" in kinds


def test_text_tool_call_markdown_fenced_and_nested_and_parameters_forms():
    for payload in [
        '```json\n{"name": "httpx", "arguments": {"target": "URL_001"}}\n```',
        '{"function": {"name": "httpx", "arguments": {"target": "URL_001"}}}',
        '{"name": "httpx", "parameters": {"target": "URL_001"}}',
        '{"name": "httpx", "args": {"target": "URL_001"}}',
        '{"name": "httpx", "input": {"target": "URL_001"}}',
        'Je lance : {"name": "httpx", "arguments": {"target": "URL_001"}}',
    ]:
        mcp = _ScriptedMcp()
        orch = _orch(RecordingObserver(), [payload, "STOP"], mcp=mcp)
        orch.run_phase("web")
        assert mcp.calls == [("httpx", {"target": "URL_001"})], payload


def test_plain_prose_still_ends_phase_as_unparsed_not_a_tool_call():
    obs = RecordingObserver()
    mcp = _ScriptedMcp()
    orch = _orch(obs, ["je reflechis a la cible, sans outil"], mcp=mcp)
    orch.run_phase("web")
    assert mcp.calls == []
    assert _last(obs, "phase_end").data["reason"] == "unparsed_content"


# --- Modèles « reasoning » : blocs <think>...</think> (Foundation-Sec, etc.) -------------------


def test_strip_reasoning_removes_think_blocks():
    assert _strip_reasoning("<think>je planifie</think>PHASE_COMPLETE") == "PHASE_COMPLETE"
    assert _strip_reasoning("<THINK>x</THINK>\n{\"a\":1}") == '{"a":1}'
    assert _strip_reasoning("<think>coupé en plein milieu") == ""  # bloc non fermé
    assert _strip_reasoning("pas de think") == "pas de think"


def test_think_wrapped_tool_call_is_executed():
    # Un reasoning model raisonne puis émet l'appel en texte : la boucle doit l'exécuter.
    obs = RecordingObserver()
    mcp = _ScriptedMcp()
    orch = _orch(
        obs,
        ['<think>Je commence par sonder la cible URL_001.</think>'
         '{"name": "httpx", "arguments": {"target": "URL_001"}}', "PHASE_COMPLETE"],
        mcp=mcp,
    )
    orch.run_phase("web")
    assert mcp.calls == [("httpx", {"target": "URL_001"})]


def test_think_only_content_ends_phase_without_leaking_reasoning_snippet():
    obs = RecordingObserver()
    mcp = _ScriptedMcp()
    orch = _orch(obs, ["<think>je réfléchis sans rien décider</think>"], mcp=mcp)
    orch.run_phase("web")
    assert mcp.calls == []
    pe = _last(obs, "phase_end")
    assert pe.data["reason"] == "unparsed_content"
    assert pe.data.get("snippet", "") == ""  # le raisonnement n'atterrit pas dans le journal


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
    orch = _orch(obs, ["PHASE_COMPLETE"], discovered=True)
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
    orch = _orch(obs, ["Tout est dit. PHASE_COMPLETE"], discovered=True)
    orch.run_phase("web")
    pe = _last(obs, "phase_end")
    assert pe.data["reason"] == "phase_complete"
    assert "snippet" not in pe.data


def test_phase_end_reason_stop():
    obs = RecordingObserver()
    orch = _orch(obs, ["STOP"], discovered=True)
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


# --- Redaction à la frontière d'émission : tout événement est detect()-propre ------------------
#
# Le modèle ne détient que des placeholders, mais ce qu'il écrit (arguments d'outil, titre de
# finding, contenu non parsé) est émis tel quel. Un modèle qui hallucine (ou qu'on injecte) peut y
# mettre un littéral ; ``_emit`` le masque donc avant qu'il n'atteigne un sink. Seul l'événement
# est expurgé : le flux de contrôle (appel MCP, état, graphe) voit toujours la valeur d'origine.

_MARK = "[redacted]"


def test_tool_call_args_literal_is_redacted_but_placeholder_survives_and_mcp_sees_original():
    obs = RecordingObserver()
    mcp = _ScriptedMcp()
    orch = _orch(
        obs,
        [_tool("httpx", {"target": "http://10.0.0.5", "flags": "URL_001"}), "PHASE_COMPLETE"],
        mcp=mcp,
    )
    orch.run_phase("web")
    call = [e for e in obs.events if e.kind == "tool_call"][0]
    assert call.data["args"] == {"target": _MARK, "flags": "URL_001"}  # placeholder intact
    assert "10.0.0.5" not in json.dumps(call.as_dict())
    # L'exécution, elle, n'est pas altérée : le MCP reçoit l'argument d'origine.
    assert mcp.calls == [("httpx", {"target": "http://10.0.0.5", "flags": "URL_001"})]
    assert orch.state.tool_history[0]["call"]["args"]["target"] == "http://10.0.0.5"


def test_finding_title_literal_is_redacted_but_stored_finding_is_unchanged():
    obs = RecordingObserver()
    finding_json = json.dumps(
        {"title": "Fuite du compte admin@corp.local sur URL_001", "evidence": "GET URL_001 -> 200",
         "status": "confirmed", "severity": "high"}
    )
    orch = _orch(obs, [finding_json, "PHASE_COMPLETE"])
    findings = orch.run_phase("web")
    ev = [e for e in obs.events if e.kind == "finding"][0]
    assert ev.data["title"] == f"Fuite du compte {_MARK} sur URL_001"
    assert "corp.local" not in json.dumps(ev.as_dict())
    assert findings[0].title == "Fuite du compte admin@corp.local sur URL_001"  # état intact


def test_unparsed_phase_end_snippet_literal_is_redacted():
    obs = RecordingObserver()
    orch = _orch(obs, ["je pense que la cible est 192.168.1.9 et URL_001"])
    orch.run_phase("web")
    pe = _last(obs, "phase_end")
    assert pe.data["reason"] == "unparsed_content"
    assert _MARK in pe.data["snippet"] and "192.168.1.9" not in pe.data["snippet"]
    assert "URL_001" in pe.data["snippet"]


def test_every_emitted_event_is_detect_clean_under_a_hallucinating_model():
    obs = RecordingObserver()
    finding_json = json.dumps(
        {"title": "XSS sur https://juice-shop.com/rest", "evidence": "GET URL_001 payload reflected",
         "status": "confirmed", "severity": "high"}
    )
    orch = _orch(
        obs,
        [_tool("httpx", {"target": "https://juice-shop.com"}), finding_json, "scan de 10.0.0.5 fini"],
    )
    orch.run_phase("web")
    blob = json.dumps([e.as_dict() for e in obs.events], ensure_ascii=False)
    assert "juice-shop" not in blob and "10.0.0.5" not in blob
    assert detect(blob) == []
    assert detect("https://juice-shop.com") != []  # contrôle négatif : le détecteur mord


def test_redact_helper_handles_nested_values_and_passes_other_types_through():
    assert _redact("rien a voir ici URL_001 CRED_002") == "rien a voir ici URL_001 CRED_002"
    assert _redact("a 10.0.0.5 b 10.0.0.6 c") == f"a {_MARK} b {_MARK} c"
    nested = {"k": ["x 10.0.0.5", {"deep": "http://10.0.0.5/y"}], "n": 3, "b": True, "z": None}
    assert _redact(nested) == {"k": [f"x {_MARK}", {"deep": _MARK}], "n": 3, "b": True, "z": None}
    assert _redact(("a@corp.local",)) == [_MARK]  # tuple -> liste (JSON-plain)
    assert _redact({"http://10.0.0.5": "v"}) == {_MARK: "v"}  # une clé écrite par le modèle aussi


# --- Fermeture par défaut : le résultat expurgé est TOUJOURS detect()-propre -------------------


@pytest.mark.parametrize(
    "literal",
    [
        "mongodb://u:p@10.0.0.5/db",
        "postgres://admin:s3cret@db.corp.local:5432/app",
        "ftp://bob:pw@10.0.0.5",
    ],
)
def test_redact_fails_closed_on_credentialed_urls(literal):
    # Masquer les spans laisse parfois une forme ``scheme://[redacted]:[redacted]@[redacted]`` que
    # detect() signale encore : dans ce cas la chaîne entière devient le seul marqueur.
    assert detect(literal) != []  # le littéral est bien une fuite
    out = _redact(f"cible {literal} ici")
    assert detect(out) == []
    assert out == _MARK
    # Même garantie à travers un événement complet (valeur d'argument d'outil).
    obs = RecordingObserver()
    _orch(obs, [_tool("httpx", {"target": literal}), "PHASE_COMPLETE"]).run_phase("web")
    call = [e for e in obs.events if e.kind == "tool_call"][0]
    assert call.data["args"] == {"target": _MARK}
    assert detect(json.dumps(call.as_dict(), ensure_ascii=False)) == []


def test_redact_result_is_always_detect_clean_for_a_mix_of_shapes():
    samples = [
        "http://10.0.0.5:3000/admin?x=1",
        "root@corp.local et 192.168.1.9 et https://juice-shop.com/a",
        "mongodb://u:p@10.0.0.5/db puis URL_001",
        "ssh admin@10.0.0.5 -p 22",
    ]
    for text in samples:
        assert detect(_redact(text)) == [], text


def test_redact_does_not_over_mask_placeholders_or_clean_text():
    for clean in ("URL_001", "CRED_001 sur HOST_INTERNAL_002 via IP_PRIVATE_001", "rien à masquer"):
        assert detect(clean) == []
        assert _redact(clean) == clean  # inchangé : ni marqueur ni copie altérée


def test_redaction_marker_is_pure_ascii():
    # Un marqueur hors Latin-1/cp1252 ferait planter l'affichage console sur un terminal non UTF-8.
    out = _redact("http://10.0.0.5")
    assert out == "[redacted]" and out.isascii() and "\u27e8" not in out
    assert _redact({"k": "a@corp.local x"})["k"].isascii()
