# SPDX-License-Identifier: AGPL-3.0-or-later
"""Intégration orchestrateur <-> FactGraph : routage des facts, injection du rendu, anti-éviction.

Le modèle émet des facts (``{"kind", "data"}``) par le même canal JSON que les findings
(``{"title", "evidence"}``). L'orchestrateur route chaque forme au bon endroit, injecte le rendu
du graphe dans le prompt et ré-ajoute le contrat d'usage des outils en DERNIER message à chaque
tour, pour qu'il survive quand la fenêtre glisse.
"""

import json

from lethe.gateway.vault import PrivacyVault
from lethe.model.context import (
    GRAPH_KB_MARGIN_TOKENS,
    GRAPH_RENDER_MAX_TOKENS,
    LOOP_OUTPUT_CHARS,
    LOOP_TAIL,
    estimate_tokens,
)
from lethe.orchestrator.loop import (
    GRAPH_HEADER,
    TOOL_USE_CONTRACT,
    CampaignState,
    Orchestrator,
)
from lethe.orchestrator.roles import load_role

# --- Doubles -----------------------------------------------------------------------------------


class _Response:
    def __init__(self, content="", tool_use=None, stop_reason="end_turn"):
        self.content = content
        self.tool_use = tool_use
        self.stop_reason = stop_reason


class _ScriptedModel:
    """Rejoue des contenus fixes ; garde les messages reçus à chaque appel.

    ``stop_reason`` s'applique à chaque réponse rejouée : un vrai serveur OpenAI-compatible renvoie
    ``finish_reason="stop"`` pour toute réponse texte normale.
    """

    def __init__(self, contents, stop_reason="end_turn"):
        self._contents = list(contents)
        self._stop_reason = stop_reason
        self.calls: list[list[dict]] = []

    def complete(self, messages, tools=None):
        self.calls.append(messages)
        if self._contents:
            return _Response(content=self._contents.pop(0), stop_reason=self._stop_reason)
        return _Response(stop_reason="stop")


class _Mcp:
    def list_tools(self):
        return [{"name": "nmap", "description": "scanner", "parameters": {"type": "object"}}]

    def run_tool(self, name, args):
        return {"output": f"[{name}]", "exit_code": 0}


def _state(**kw):
    return CampaignState(scope=["HOST_INTERNAL_001"], target_description="test", **kw)


def _orch_empty(vault="default"):
    v = PrivacyVault("t") if vault == "default" else vault
    return Orchestrator(_ScriptedModel([]), _Mcp(), _state(), vault=v)


def _orch_with_scripted_model(contents, vault="default"):
    v = PrivacyVault("t") if vault == "default" else vault
    return Orchestrator(_ScriptedModel(contents), _Mcp(), _state(), vault=v)


def _web_role():
    return load_role("web")


# --- Tests de la brief -------------------------------------------------------------------------


def test_model_fact_json_routed_to_graph():
    # un contenu {"kind":"service","data":{...}} atterrit dans graph, pas dans findings
    orch = _orch_with_scripted_model(
        ['{"kind":"service","data":{"host":"HOST_INTERNAL_001"}}', "STOP"]
    )
    orch.run_phase("web")
    assert orch.graph.facts("service") and orch.state.findings == []


def test_finding_json_still_routed_to_findings():
    orch = _orch_with_scripted_model(['{"title":"XSS","evidence":"PLACEHOLDER_001 reflects"}', "STOP"])
    orch.run_phase("web")
    assert len(orch.state.findings) == 1
    assert orch.graph.facts() == []


def test_build_messages_injects_graph_render():
    orch = _orch_empty()
    orch.graph.add({"kind": "flag", "data": {"val": "FLAG_001"}}, orch._vault)
    msgs = orch._build_messages(_web_role())
    assert any("FLAG_001" in m["content"] for m in msgs)


def test_build_messages_never_emits_consecutive_same_role_messages():
    # Un template strict (ex. Foundation-Sec) renvoie 400 Bad Request sur deux messages de
    # même rôle d'affilée. _build_messages empilait state+graphe (user,user) puis, en fin de
    # liste, le dernier output d'outil (user) suivi du contrat (user). Les rôles doivent alterner
    # quel que soit l'état : graphe présent et historique d'outils rempli.
    orch = _orch_empty()
    orch.graph.add({"kind": "flag", "data": {"val": "FLAG_001"}}, orch._vault)
    for i in range(LOOP_TAIL):
        orch.state.tool_history.append({"call": {"name": "nmap", "args": {"i": i}}, "output": "o" * 50})
    roles = [m["role"] for m in orch._build_messages(_web_role())]
    assert all(a != b for a, b in zip(roles, roles[1:])), roles


def test_tool_rules_reappended_last_each_turn():  # Review Focus-adjacent, acceptance 6.8
    orch = _orch_empty()
    for _ in range(30):  # window slides
        orch.state.tool_history.append({"call": {"name": "nmap"}, "output": "x" * 100})
    msgs = orch._build_messages(_web_role())
    assert "tool" in msgs[-1]["content"].lower()  # tool-use contract is the last message


# --- Routage ------------------------------------------------------------------------------------


def test_fact_continues_the_loop_and_is_visible_next_turn():
    model = _ScriptedModel(['{"kind":"cred","data":{"user":"USER_001"}}', "STOP"])
    orch = Orchestrator(model, _Mcp(), _state(gate_satisfied=True), vault=PrivacyVault("t"))
    orch.run_phase("web")
    assert len(model.calls) == 2  # le fact n'a pas arrêté la phase
    assert not any("USER_001" in m["content"] for m in model.calls[0])
    assert any("USER_001" in m["content"] for m in model.calls[1])  # injecté au tour suivant


def test_parse_fact_returns_draft_only_for_kind_and_data():
    orch = _orch_empty()
    draft = {"kind": "host", "data": {"name": "HOST_INTERNAL_001"}}
    assert orch._parse_fact(json.dumps(draft)) == draft
    assert orch._parse_fact('{"kind":"host"}') is None
    assert orch._parse_fact('{"data":{"a":"b"}}') is None
    assert orch._parse_fact('{"title":"XSS","evidence":"e"}') is None
    assert orch._parse_fact("[1, 2]") is None
    assert orch._parse_fact("not json") is None
    assert orch._parse_fact("") is None


def test_finding_wins_when_a_json_has_both_shapes():
    both = {"title": "T", "evidence": "PLACEHOLDER_001", "kind": "note", "data": {"a": "b"}}
    orch = _orch_with_scripted_model([json.dumps(both), "STOP"])
    orch.run_phase("web")
    assert len(orch.state.findings) == 1 and orch.graph.facts() == []


def test_leaking_fact_is_degraded_and_never_reaches_the_prompt():
    leak = '{"kind":"cred","data":{"host":"10.0.0.9"}}'
    model = _ScriptedModel([leak, "STOP"])
    orch = Orchestrator(model, _Mcp(), _state(gate_satisfied=True), vault=PrivacyVault("t"))
    orch.run_phase("web")  # ne lève pas, ne stoppe pas la campagne
    assert orch.graph.facts("cred") == [] and orch.graph.facts("note")
    assert len(model.calls) == 2
    assert not any("10.0.0.9" in m["content"] for call in model.calls for m in call)


def test_no_vault_still_builds_a_working_guarded_graph():
    orch = _orch_with_scripted_model(
        ['{"kind":"service","data":{"host":"HOST_INTERNAL_001"}}', '{"kind":"cred","data":{"h":"10.0.0.9"}}', "STOP"],
        vault=None,
    )
    orch.run_phase("web")
    assert [f.data["host"] for f in orch.graph.facts("service")] == ["HOST_INTERNAL_001"]
    assert orch.graph.facts("cred") == []  # la garde (IP littérale) s'applique même sans vault


def test_plain_text_does_not_end_the_phase():
    # Nouveau contrat : un texte non parsé ne clôt plus la phase (il est corrigé, la boucle continue).
    model = _ScriptedModel(["je ne sais pas quoi faire"])
    orch = Orchestrator(model, _Mcp(), _state(max_iterations=3), vault=PrivacyVault("t"))
    assert orch.run_phase("web") == []       # aucun finding
    assert len(model.calls) == 3             # tourne jusqu'à max_iterations au lieu de sortir au 1er tour


# --- Terminaison : indépendante de stop_reason, mots-clés bornés -------------------------------

_SERVER_STOP = "stop"  # finish_reason d'une réponse texte normale d'un serveur OpenAI-compatible


def test_fact_with_real_server_stop_reason_is_routed_not_dropped():
    model = _ScriptedModel(
        ['{"kind":"service","data":{"host":"HOST_INTERNAL_001"}}', "STOP"], stop_reason=_SERVER_STOP
    )
    orch = Orchestrator(model, _Mcp(), _state(gate_satisfied=True), vault=PrivacyVault("t"))
    orch.run_phase("web")
    assert [f.data["host"] for f in orch.graph.facts("service")] == ["HOST_INTERNAL_001"]
    assert len(model.calls) == 2  # le fact n'a pas terminé la phase


def test_finding_with_real_server_stop_reason_is_routed_not_dropped():
    model = _ScriptedModel(
        ['{"title":"XSS","evidence":"PLACEHOLDER_001 reflects"}', "STOP"], stop_reason=_SERVER_STOP
    )
    orch = Orchestrator(model, _Mcp(), _state(gate_satisfied=True), vault=PrivacyVault("t"))
    orch.run_phase("web")
    assert len(orch.state.findings) == 1 and orch.graph.facts() == []
    assert len(model.calls) == 2


def test_fact_value_containing_stopped_does_not_end_the_phase():
    stopped = '{"kind":"note","data":{"x":"scan STOPPED at login"}}'
    host = '{"kind":"host","data":{"name":"HOST_INTERNAL_001"}}'
    model = _ScriptedModel([stopped, host, "STOP"])
    orch = Orchestrator(model, _Mcp(), _state(gate_satisfied=True), vault=PrivacyVault("t"))
    orch.run_phase("web")
    assert [f.data["x"] for f in orch.graph.facts("note")] == ["scan STOPPED at login"]
    assert orch.graph.facts("host")  # le tour suivant a bien eu lieu
    assert len(model.calls) == 3


def test_finding_mentioning_nonstop_does_not_end_the_phase():
    finding = '{"title":"NONSTOP retries","evidence":"PLACEHOLDER_001 PHASE_COMPLETEX"}'
    model = _ScriptedModel([finding, "STOP"])
    orch = Orchestrator(model, _Mcp(), _state(gate_satisfied=True), vault=PrivacyVault("t"))
    orch.run_phase("web")
    assert len(orch.state.findings) == 1 and len(model.calls) == 2


def test_end_signals_end_the_phase_whatever_the_stop_reason():
    for content in ("STOP", "PHASE_COMPLETE", "Tout est fait. PHASE_COMPLETE.", "Je dois STOP ici"):
        for reason in ("end_turn", _SERVER_STOP):
            model = _ScriptedModel([content, '{"kind":"host","data":{"name":"HOST_INTERNAL_001"}}'], stop_reason=reason)
            orch = Orchestrator(model, _Mcp(), _state(gate_satisfied=True), vault=PrivacyVault("t"))
            orch.run_phase("web")
            assert len(model.calls) == 1 and orch.graph.facts() == [], (content, reason)


def test_unparseable_text_does_not_end_phase_and_next_fact_is_processed():
    # Le texte non parsé ne clôt plus la phase : le tour suivant (un fact) est bien traité.
    for reason in ("end_turn", _SERVER_STOP):
        model = _ScriptedModel(["je réfléchis encore", '{"kind":"host","data":{"name":"HOST_INTERNAL_001"}}'], stop_reason=reason)
        orch = Orchestrator(model, _Mcp(), _state(max_iterations=5), vault=PrivacyVault("t"))
        orch.run_phase("web")
        assert len(model.calls) >= 2 and len(orch.graph.facts()) == 1


def test_max_iterations_still_caps_a_model_that_never_stops():
    fact = '{"kind":"note","data":{"x":"PLACEHOLDER_001"}}'
    model = _ScriptedModel([fact] * 50, stop_reason=_SERVER_STOP)
    orch = Orchestrator(model, _Mcp(), _state(max_iterations=4), vault=PrivacyVault("t"))
    orch.run_phase("web")
    assert len(model.calls) == 4


# --- Injection du graphe ------------------------------------------------------------------------


def test_graph_message_is_structured_and_follows_the_state_summary():
    orch = _orch_empty()
    orch.graph.add({"kind": "host", "data": {"name": "HOST_INTERNAL_001"}}, orch._vault)
    msgs = orch._build_messages(_web_role())
    # Après fusion des rôles, état + graphe forment l'unique message user qui suit le système.
    assert msgs[0]["role"] == "system"
    user_msg = msgs[1]
    assert user_msg["role"] == "user"
    assert user_msg["content"].startswith("Phase:")  # l'état d'abord
    assert user_msg["content"].index("Phase:") < user_msg["content"].index(GRAPH_HEADER)  # puis le graphe
    assert "[host]" in user_msg["content"] and "HOST_INTERNAL_001" in user_msg["content"]


def test_empty_graph_injects_no_empty_section():
    msgs = _orch_empty()._build_messages(_web_role())
    assert not any(GRAPH_HEADER.strip() in m["content"] for m in msgs)


def test_high_value_facts_survive_a_crowded_graph_in_the_prompt():
    orch = _orch_empty()
    v = orch._vault
    for i in range(200):
        for kind in ("host", "service", "vuln", "note"):  # assez pour dépasser le budget de rendu
            orch.graph.add({"kind": kind, "data": {"ref": f"REF_{kind}_{i:03d}", "pad": "p" * 250}}, v)
    orch.graph.add({"kind": "flag", "data": {"val": "FLAG_001"}}, v)
    orch.graph.add({"kind": "cred", "data": {"user": "USER_001", "pass": "SECRET_001"}}, v)
    orch.graph.add({"kind": "loot", "data": {"file": "FILE_001"}}, v)
    prompt = "\n".join(m["content"] for m in orch._build_messages(_web_role()))
    for marker in ("FLAG_001", "USER_001", "FILE_001"):
        assert marker in prompt
    merged = next(m["content"] for m in orch._build_messages(_web_role()) if GRAPH_HEADER in m["content"])
    # Isole la section graphe du message fusionné (bornée entre son en-tête et le contrat accolé).
    graph_body = merged.split(GRAPH_HEADER, 1)[1].split(TOOL_USE_CONTRACT)[0]
    graph_msg = GRAPH_HEADER + graph_body
    assert estimate_tokens(graph_msg) <= GRAPH_RENDER_MAX_TOKENS + estimate_tokens(GRAPH_HEADER) + 1
    assert "tronqué" in graph_msg  # le budget a bien joué : ce sont les moins précieux qui sautent


# --- Anti-éviction ------------------------------------------------------------------------------


def test_contract_is_last_even_with_full_history_and_graph():
    orch = _orch_empty()
    for i in range(LOOP_TAIL * 3):
        orch.state.tool_history.append({"call": {"name": "nmap", "args": {"i": i}}, "output": "o" * 9000})
    orch.graph.add({"kind": "flag", "data": {"val": "FLAG_001"}}, orch._vault)
    msgs = orch._build_messages(_web_role())
    # Le contrat reste en dernier ; fusionné au dernier output d'outil, il termine ce message user.
    assert msgs[-1]["role"] == "user" and msgs[-1]["content"].endswith(TOOL_USE_CONTRACT)
    assert msgs[0]["role"] == "system"


def test_contract_covers_tools_findings_facts_and_stop_words():
    low = TOOL_USE_CONTRACT.lower()
    assert "tool" in low
    # Reporting-as-a-tool : le contrat oriente vers les outils report_finding / record_fact
    # (canal de tool-calling), et nomme leurs champs.
    assert "report_finding" in TOOL_USE_CONTRACT and "title" in low and "evidence" in low
    assert "record_fact" in TOOL_USE_CONTRACT and "kind" in low and "data" in low
    assert "PHASE_COMPLETE" in TOOL_USE_CONTRACT and "STOP" in TOOL_USE_CONTRACT


def test_contract_requires_passing_the_opaque_target_token():
    # Sans cette règle, un petit modèle invente une vraie URL/hôte comme cible d'outil,
    # que le garde d'exfiltration rejette (jeton inconnu) -> aucun scan réel ne part.
    low = TOOL_USE_CONTRACT.lower()
    assert "token" in low
    assert "never invent" in low or "never guess" in low or "n'invente" in low


def test_contract_is_compact_and_fits_the_graph_margin_with_the_render():
    # Le préflight réserve GRAPH_KB_MARGIN_TOKENS pour graphe (+ KB) ; le rendu borné, son titre
    # et le contrat doivent y tenir (estimation ; l'estimateur sous-compte jusqu'à ~2x).
    assert estimate_tokens(TOOL_USE_CONTRACT) <= 200
    total = GRAPH_RENDER_MAX_TOKENS + estimate_tokens(GRAPH_HEADER) + estimate_tokens(TOOL_USE_CONTRACT)
    assert total <= GRAPH_KB_MARGIN_TOKENS
    # Pire cas réel : l'estimateur (len // 4) sous-compte ~2x le texte dense en placeholders. À 900,
    # 2 x (900 + ~112) ~ 2024 : dans la marge de 2000 à une tolérance de 50 tokens près.
    assert 2 * total <= GRAPH_KB_MARGIN_TOKENS + 50


def test_history_tail_and_output_cut_follow_the_shared_loop_constants():
    orch = _orch_empty()
    for i in range(LOOP_TAIL + 5):
        orch.state.tool_history.append({"call": {"name": "nmap", "args": {"i": i}}, "output": "z" * (LOOP_OUTPUT_CHARS + 500)})
    msgs = orch._build_messages(_web_role())
    calls = [m for m in msgs if m["role"] == "assistant"]
    outputs = [m for m in msgs if m["content"].startswith("z")]
    assert len(calls) == LOOP_TAIL and len(outputs) == LOOP_TAIL
    # Chaque output est coupé à LOOP_OUTPUT_CHARS ; le dernier porte en plus le contrat fusionné.
    assert all(m["content"][:LOOP_OUTPUT_CHARS] == "z" * LOOP_OUTPUT_CHARS for m in outputs)
    assert all(len(m["content"]) == LOOP_OUTPUT_CHARS for m in outputs[:-1])
    assert outputs[-1]["content"].endswith(TOOL_USE_CONTRACT)
    assert json.loads(calls[0]["content"])["args"]["i"] == 5  # les plus récents sont gardés
