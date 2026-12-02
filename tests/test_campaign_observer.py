# SPDX-License-Identifier: AGPL-3.0-or-later
"""Câblage de l'observabilité dans ``run_campaign`` + preuve anti-fuite du JSONL.

Modèle et MCP scriptés, ``tmp_path`` pour les journaux : aucun accès réseau. Le test central
(``test_jsonl_has_no_real_value_adversarial``) est l'acceptation sécurité de la fonctionnalité :
le journal JSONL complet ne doit contenir AUCUNE vraie valeur (``detect()`` vide), avec un contrôle
négatif pour prouver que le détecteur mord réellement.
"""

import json
import signal

import pytest

from lethe.campaign import Scope, run_campaign
from lethe.gateway.tokenizer import detect
from lethe.mcp.guard import CompletedRun
from lethe.model.context import ContextBudgetError
from lethe.observability.observer import JsonlObserver, RecordingObserver

# --- Doubles -----------------------------------------------------------------------------------


class _Response:
    def __init__(self, content="", tool_use=None, stop_reason="stop"):
        self.content = content
        self.tool_use = tool_use
        self.stop_reason = stop_reason
        self.usage = {}


class _StubModel:
    """Modèle scripté : un ``dict`` est un appel d'outil, une ``str`` un contenu texte.

    Un ``Exception`` du script est levée (panne modèle/transport en cours de campagne).
    """

    def __init__(self, script=(), num_ctx=65536, max_tokens=4096):
        self._script = list(script)
        self.num_ctx = num_ctx
        self.max_tokens = max_tokens

    def complete(self, messages, tools=None):
        if self._script:
            step = self._script.pop(0)
            if isinstance(step, Exception):
                raise step
            if isinstance(step, dict):
                return _Response(tool_use=step)
            return _Response(content=step)
        return _Response()

    def close(self):
        pass


class _ScriptedMcp:
    """MCP scripté : rejoue ``outputs`` (un par appel d'outil), puis ``[mock output]``."""

    def __init__(self, outputs=()):
        self._outputs = list(outputs)
        self.calls = []

    def list_tools(self):
        return [{"name": "httpx", "description": "probe", "parameters": {"type": "object"}}]

    def run_tool(self, name, args):
        self.calls.append((name, args))
        output = self._outputs.pop(0) if self._outputs else "[mock output]"
        return {"output": output, "exit_code": 0, "timed_out": False, "withheld": [], "error": None}


class _FakeGuard:
    """Garde d'exécution : renvoie une sortie brute (avec de VRAIES valeurs) à assainir."""

    def __init__(self, stdout="fake output"):
        self._stdout = stdout

    def run(self, argv, **kwargs):
        return CompletedRun(
            exit_code=0, stdout=self._stdout, stderr="", timed_out=False, duration_seconds=0.1
        )


def _httpx(target="URL_001"):
    return {"name": "httpx", "args": {"target": target}}


def _patch_mcp(monkeypatch, mcp):
    """``run_campaign`` construit son McpServer : on lui substitue le MCP scripté."""
    monkeypatch.setattr("lethe.campaign.McpServer", lambda **kwargs: mcp)


def _jsonl_lines(path):
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


_SCOPE = Scope(targets=["http://t.example"])

# --- campaign_end / refused ----------------------------------------------------------------------


def test_campaign_end_emitted_with_findings_and_duration(monkeypatch):
    obs = RecordingObserver()
    finding = json.dumps({"title": "Exposed admin on URL_001", "evidence": "GET URL_001/admin -> 200"})
    _patch_mcp(monkeypatch, _ScriptedMcp())
    res = run_campaign(
        # Campagne à 2 phases : recon (gardée par feroxbuster) puis exploit (gardée par nuclei).
        _SCOPE,
        model=_StubModel([
            {"name": "feroxbuster", "args": {"target": "URL_001"}}, finding, "PHASE_COMPLETE",  # recon
            {"name": "nuclei", "args": {"target": "URL_001"}}, "PHASE_COMPLETE",  # exploit
        ]),
        observer=obs,
    )
    end = [e for e in obs.events if e.kind == "campaign_end"]
    assert len(end) == 1 and obs.events[-1] is end[0]  # unique, et dernier événement
    assert end[0].data["findings"] == len(res.findings) == 1  # le finding de la recon persiste
    assert isinstance(end[0].data["duration_s"], int) and end[0].data["duration_s"] >= 0
    # Phase/itération courantes portées par l'Event, jamais dupliquées dans data (clés réservées).
    assert set(end[0].data) == {"findings", "duration_s"}
    assert end[0].iteration == 2  # dernière itération de la phase exploit (budget par phase)


def test_campaign_end_not_emitted_when_the_campaign_raises(monkeypatch):
    obs = RecordingObserver()
    _patch_mcp(monkeypatch, _ScriptedMcp())
    with pytest.raises(RuntimeError, match="transport down"):
        run_campaign(_SCOPE, model=_StubModel([RuntimeError("transport down")]), observer=obs)
    assert not any(e.kind == "campaign_end" for e in obs.events)


def test_refused_emitted_before_the_exception_propagates():
    obs = RecordingObserver()
    with pytest.raises(ContextBudgetError) as exc_info:
        run_campaign(_SCOPE, model=_StubModel(num_ctx=128), observer=obs)
    assert [e.kind for e in obs.events] == ["refused"]  # rien d'autre : aucun outil n'a tourné
    refused = obs.events[0]
    assert refused.data == {"message": str(exc_info.value)}
    assert "num_ctx trop petit" in refused.data["message"]
    assert refused.iteration == 0


def test_refused_event_is_json_plain_and_keeps_reserved_keys_clean():
    obs = RecordingObserver()
    with pytest.raises(ContextBudgetError):
        run_campaign(_SCOPE, model=_StubModel(num_ctx=128), observer=obs)
    row = json.loads(json.dumps(obs.events[0].as_dict()))
    assert row["kind"] == "refused" and row["phase"] and row["iteration"] == 0 and row["ts"]


def test_refused_still_purges_the_vault(monkeypatch):
    # L'émission de `refused` ne doit pas court-circuiter le finally existant (purge du vault).
    from lethe.gateway.vault import PrivacyVault

    created: list[PrivacyVault] = []

    class SpyVault(PrivacyVault):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created.append(self)

    monkeypatch.setattr("lethe.campaign.PrivacyVault", SpyVault)
    scope = Scope(targets=["http://10.0.0.5:3000"], credentials={"admin": "zorgblatt"})
    with pytest.raises(ContextBudgetError):
        run_campaign(scope, model=_StubModel(num_ctx=128), observer=RecordingObserver())
    assert len(created) == 1 and created[0].is_expired()


def test_run_campaign_does_not_close_the_callers_observer(monkeypatch):
    class _Spy(RecordingObserver):
        closed = 0

        def close(self):
            self.closed += 1

    obs = _Spy()
    _patch_mcp(monkeypatch, _ScriptedMcp())
    run_campaign(_SCOPE, model=_StubModel(["PHASE_COMPLETE"]), observer=obs)
    assert obs.closed == 0  # la fermeture appartient à l'appelant (le CLI, ici)


def test_observer_is_opt_in(monkeypatch, capsys):
    # Sans observer : comportement inchangé (seul le BANNER est imprimé), aucun fichier créé.
    _patch_mcp(monkeypatch, _ScriptedMcp())
    res = run_campaign(_SCOPE, model=_StubModel([_httpx(), "PHASE_COMPLETE"]))
    out = capsys.readouterr().out
    assert res.findings == [] and "AUTORISÉ" in out
    assert "phase_start" not in out and "campagne terminée" not in out.lower()


# --- Anti-fuite : le JSONL ne contient aucune vraie valeur (acceptation sécurité, obs id 1) -----


def _run_scripted_campaign_writing_jsonl(path, monkeypatch, tool_outputs):
    """Campagne scriptée dont chaque sortie d'outil est en forme placeholder, journal JSONL réel."""
    script = [_httpx() for _ in tool_outputs] + [
        json.dumps({"title": "Admin exposé sur URL_001", "evidence": "GET URL_001/admin -> 200"}),
        json.dumps({"kind": "host", "data": {"name": "HOST_INTERNAL_002"}}),
        "PHASE_COMPLETE",
    ]
    _patch_mcp(monkeypatch, _ScriptedMcp(tool_outputs))
    sink = JsonlObserver(path)
    try:
        run_campaign(_SCOPE, model=_StubModel(script), observer=sink)
    finally:
        sink.close()


def test_jsonl_has_no_real_value_adversarial(tmp_path, monkeypatch):
    # Sorties d'outils (mockées) truffées de placeholders qui MIMENT de vraies valeurs : le JSONL
    # complet doit être detect()-propre. (Obs id 1 : placeholders collés, entre crochets, etc.)
    p = tmp_path / "e.jsonl"
    _run_scripted_campaign_writing_jsonl(
        p,
        monkeypatch,
        tool_outputs=[
            "URL_001 [200] IP[IP_PRIVATE_001] host HOST_INTERNAL_002 cred CRED_001",
            "found CRED_001 at URL_001/admin user USER_001 -pCRED_001",
        ],
    )
    blob = p.read_text(encoding="utf-8")

    # Le test n'est pas vacueux : le journal contient bien les événements et les placeholders.
    assert "tool_result" in blob and "URL_001" in blob and "CRED_001" in blob
    assert "finding" in blob and "campaign_end" in blob

    assert detect(blob) == []  # aucune vraie valeur nulle part dans le journal

    # Contrôle négatif : le détecteur mord réellement sur une vraie valeur.
    assert detect("http://10.0.0.5/x") != []


def test_leaky_tool_output_is_scrubbed_by_the_emit_redaction(tmp_path, monkeypatch):
    # Défense en profondeur : même si une sortie d'outil contenait une vraie valeur (ce que
    # l'assainissement du MCP est censé empêcher en amont), la redaction à l'émission la masque
    # avant le sink JSONL. Le journal reste detect()-propre.
    p = tmp_path / "leaky.jsonl"
    _run_scripted_campaign_writing_jsonl(
        p, monkeypatch, tool_outputs=["server at http://10.0.0.5/x answered"]
    )
    blob = p.read_text(encoding="utf-8")
    assert "10.0.0.5" not in blob and detect(blob) == []
    assert "server at [redacted] answered" in blob  # non vacueux : masqué, pas supprimé


def test_leak_detector_bites_when_the_redaction_is_bypassed(tmp_path, monkeypatch):
    # Contrôle négatif de bout en bout : avec la redaction neutralisée, une vraie valeur atterrit
    # telle quelle dans le JSONL (le sink ne filtre rien lui-même) et c'est bien `detect()` qui la
    # voit. Prouve que l'assertion anti-fuite ci-dessus n'est pas tautologique.
    monkeypatch.setattr("lethe.orchestrator.loop._redact", lambda value: value)
    p = tmp_path / "leaky.jsonl"
    _run_scripted_campaign_writing_jsonl(
        p, monkeypatch, tool_outputs=["server at http://10.0.0.5/x answered"]
    )
    assert detect(p.read_text(encoding="utf-8")) != []


def test_jsonl_has_no_real_value_through_the_real_mcp_sanitizer(tmp_path):
    # Bout en bout avec le VRAI McpServer : la garde d'exécution rend une sortie brute pleine de
    # vraies valeurs (URL, IP, domaine interne, mot de passe du scope) ; l'assainissement du
    # gateway les remplace par des placeholders AVANT que l'orchestrateur n'émette l'événement.
    secret = "zorgblatt"
    raw = (
        "HTTP/1.1 200 OK from http://10.0.0.5:3000/admin ; backend 192.168.1.9 ; "
        f"db.corp.local ; login admin / {secret}"
    )
    p = tmp_path / "e.jsonl"
    scope = Scope(targets=["http://10.0.0.5:3000"], credentials={"admin": secret})
    sink = JsonlObserver(p)
    try:
        run_campaign(
            scope,
            model=_StubModel([_httpx(), "PHASE_COMPLETE"]),
            guard=_FakeGuard(stdout=raw),
            observer=sink,
        )
    finally:
        sink.close()
    blob = p.read_text(encoding="utf-8")

    # Le brut, lui, contenait bien de vraies valeurs : la garde les a effectivement retirées.
    assert detect(raw) != []
    assert secret not in blob and "10.0.0.5" not in blob and "corp.local" not in blob
    assert detect(blob) == []

    # Non vacueux : le journal porte bien le résultat d'outil, en placeholders.
    rows = [json.loads(line) for line in _jsonl_lines(p)]
    result = next(r for r in rows if r["kind"] == "tool_result")
    assert result["exit_code"] == 0 and "URL_" in result["output_snippet"]


def test_jsonl_is_detect_clean_even_when_the_model_hallucinates_literals(tmp_path, monkeypatch):
    # Garantie §6.4 de bout en bout face à un modèle qui écrit de VRAIES valeurs (hallucination
    # ou injection) dans un argument d'outil, un titre de finding ou un contenu non parsé : la
    # redaction à la frontière d'émission les masque avant le sink JSONL.
    p = tmp_path / "e.jsonl"
    finding = json.dumps(
        {"title": "Fuite admin@corp.local sur https://juice-shop.com", "evidence": "GET URL_001 -> 200"}
    )
    script = [
        {"name": "httpx", "args": {"target": "https://juice-shop.com", "flags": "URL_001"}},
        finding,
        "terminé, la cible 10.0.0.5 est faible",
    ]
    mcp = _ScriptedMcp(["URL_001 [200]"])
    _patch_mcp(monkeypatch, mcp)
    sink = JsonlObserver(p)
    try:
        run_campaign(_SCOPE, model=_StubModel(script), observer=sink)
    finally:
        sink.close()
    blob = p.read_text(encoding="utf-8")

    assert detect(blob) == []  # aucune vraie valeur, même écrite par le modèle
    assert "juice-shop" not in blob and "corp.local" not in blob and "10.0.0.5" not in blob
    # Non vacueux : les événements sont là, le marqueur aussi, et le placeholder est intact.
    assert "[redacted]" in blob and "URL_001" in blob
    assert '"kind": "finding"' in blob and '"kind": "campaign_end"' in blob
    # Contrôle négatif conservé : le détecteur mord sur une vraie valeur.
    assert detect("http://10.0.0.5/x") != []
    # Le flux de contrôle n'a pas été altéré : le MCP a reçu l'argument d'origine.
    assert mcp.calls[0][1]["target"] == "https://juice-shop.com"


def test_jsonl_is_detect_clean_when_the_real_mcp_rejects_a_hallucinated_target(tmp_path):
    # Même scénario avec le VRAI McpServer : la cible inventée est refusée (placeholder inconnu),
    # et le journal reste detect()-propre.
    p = tmp_path / "e.jsonl"
    scope = Scope(targets=["http://10.0.0.5:3000"])
    sink = JsonlObserver(p)
    try:
        run_campaign(
            scope,
            model=_StubModel([_httpx("http://10.0.0.5:3000"), "PHASE_COMPLETE"]),
            guard=_FakeGuard(),
            observer=sink,
        )
    finally:
        sink.close()
    blob = p.read_text(encoding="utf-8")
    assert "10.0.0.5" not in blob and detect(blob) == []
    assert '"kind": "tool_call"' in blob  # l'appel est bien journalisé, expurgé


# --- Durabilité : un crash en cours de campagne laisse un JSONL valide ---------------------------


def test_jsonl_survives_a_mid_run_exception(tmp_path, monkeypatch):
    # La campagne lève après un outil : le journal (flush par ligne) reste valide, sans close().
    p = tmp_path / "e.jsonl"
    _patch_mcp(monkeypatch, _ScriptedMcp(["URL_001 [200]"]))
    sink = JsonlObserver(p)  # volontairement NON fermé avant lecture : comme après un vrai crash
    try:
        with pytest.raises(RuntimeError, match="modèle injoignable"):
            run_campaign(
                _SCOPE,
                model=_StubModel([_httpx(), RuntimeError("modèle injoignable")]),
                observer=sink,
            )
        lines = _jsonl_lines(p)
        rows = [json.loads(line) for line in lines]  # chaque ligne est un JSON valide
    finally:
        sink.close()

    assert [r["kind"] for r in rows] == ["phase_start", "tool_call", "tool_result"]
    assert rows[2]["output_snippet"] == "URL_001 [200]"  # l'événement d'avant le crash est là
    assert all({"ts", "phase", "iteration", "kind"} <= set(r) for r in rows)


def test_sigint_handler_is_restored_when_observer_is_wired(monkeypatch):
    # Le câblage de l'observer ne doit pas fuir de handler SIGINT, même quand la campagne lève.
    before = signal.getsignal(signal.SIGINT)
    _patch_mcp(monkeypatch, _ScriptedMcp())
    with pytest.raises(RuntimeError):
        run_campaign(
            _SCOPE, model=_StubModel([RuntimeError("boom")]), observer=RecordingObserver()
        )
    assert signal.getsignal(signal.SIGINT) is before
