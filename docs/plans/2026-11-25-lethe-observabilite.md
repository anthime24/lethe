# Observabilité de campagne — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rendre une campagne `lethe run` observable en direct (flux console lisible + résumé de fin) et après coup (journal JSONL durable), via un flux d'événements unique émis par l'orchestrateur.

**Architecture:** Un type `Event` structuré (placeholders only) ; l'`Orchestrator` reçoit un `Observer` optionnel et émet un événement à chaque étape ; la CLI branche deux sinks sur ce flux via un fan-out — `ConsoleObserver` (live + récap de fin) et `JsonlObserver` (1 ligne/événement, flushé en direct). L'orchestrateur ignore le formatage.

**Tech Stack:** Python 3.12+, stdlib seule (dataclasses, json, datetime, typing, sys). Aucune nouvelle dépendance.

**Spec:** `docs/design/2026-11-25-lethe-observabilite-design.md`

**Base:** construit sur la branche `fix/target-token-rule` (commit 7f9ebc9) — à merger sur `master` avant exécution (correctif validé, 868 tests), car ce plan modifie `loop.py` que ce correctif touche aussi.

## Global Constraints

- Python 3.12+ ; en-tête `# SPDX-License-Identifier: Apache-2.0` en 1re ligne de chaque nouveau fichier.
- **Stdlib uniquement** (pas de dépendance nouvelle).
- **Forme placeholder uniquement** dans tout événement et dans le JSONL ; le JSONL **n'est jamais réhydraté** (seul le rapport final l'est). Snippets de sortie d'outil pris sur `result["output"]` (déjà sanitizé par le gateway) et tronqués ~200 c.
- **Écriture live** : `JsonlObserver` flush à chaque `emit`.
- **Opt-in bibliothèque** : `run_campaign`/`Orchestrator` sans observateur → `NullObserver`, aucun coût, sortie inchangée.
- **Flux live par défaut on** ; `--quiet` supprime TOUT le flux console (résumé compris) ; `-v/--verbose` ajoute les snippets.
- **Pas de régression** : les 868 tests passent ; chaque composant a sa batterie.

## Review Focus

1. **Une vraie valeur dans un événement/JSONL** (anti-objectif n°1) : un run dont les sorties d'outils portent des placeholders ne doit laisser AUCUNE vraie valeur dans le JSONL. → test anti-fuite adversarial + contrôle négatif dans Task 4.
2. **Durabilité sur crash** : une campagne qui lève après quelques itérations laisse un JSONL valide contenant les événements d'avant-crash (flush par ligne). → Task 2 (flush) + Task 4 (campagne qui lève).
3. **`phase_end.reason` juste** : `unparsed_content` (+ snippet) vs `max_iterations` vs `stop`/`phase_complete` — la boucle actuelle les confond en un seul `break`. → Task 3.
4. **`--quiet` supprime TOUT le console** (y compris le résumé) mais le JSONL reste écrit. → Task 4.
5. **Appelant sans observateur** : aucune sortie supplémentaire, aucun fichier. → Task 3 + Task 4.

---

## Task 1 : Modèle d'événement

**Files:**
- Create: `lethe/observability/__init__.py` (vide + SPDX)
- Create: `lethe/observability/events.py`
- Test: `tests/observability/__init__.py`, `tests/observability/test_events.py`

**Interfaces:**
- Produces :
  - `EVENT_KINDS: frozenset[str]` = `{"phase_start","tool_call","tool_result","finding","fact","phase_end","campaign_end","refused","error"}`.
  - `@dataclass(frozen=True) class Event: ts: str; phase: str; iteration: int; kind: str; data: dict`.
  - `Event.now(kind: str, phase: str, iteration: int, **data) -> Event` (classmethod) : horodate en ISO 8601 UTC (`datetime.now(timezone.utc).isoformat()`), valide `kind ∈ EVENT_KINDS` (sinon `ValueError`).
  - `Event.as_dict(self) -> dict` : `{"ts","phase","iteration","kind", **data}` (data aplati au niveau racine ; clés réservées ts/phase/iteration/kind non écrasables).

- [ ] **Step 1 : tests rouges**

```python
def test_now_builds_valid_event_with_iso_ts():
    e = Event.now("tool_call", phase="web", iteration=3, tool="whatweb", args={"target": "URL_001"})
    assert e.kind == "tool_call" and e.phase == "web" and e.iteration == 3
    assert e.data["tool"] == "whatweb"
    datetime.fromisoformat(e.ts)  # ne lève pas

def test_unknown_kind_rejected():
    with pytest.raises(ValueError):
        Event.now("wizard", phase="web", iteration=1)

def test_as_dict_flattens_data_at_root():
    d = Event.now("finding", phase="web", iteration=2, title="XSS", status="unconfirmed").as_dict()
    assert d["kind"] == "finding" and d["title"] == "XSS" and d["status"] == "unconfirmed"
    assert set(["ts","phase","iteration","kind"]).issubset(d)
```

- [ ] **Step 2 : lancer → échec** (`python3 -m pytest tests/observability/test_events.py -v` → ImportError)
- [ ] **Step 3 : implémenter `events.py`** selon Interfaces.
- [ ] **Step 4 : lancer → vert**
- [ ] **Step 5 : commit** (`feat(observability): structured Event model`)

---

## Task 2 : Sinks (Null / Jsonl / Console+résumé / Fanout)

**Files:**
- Create: `lethe/observability/observer.py`
- Test: `tests/observability/test_observer.py`

**Interfaces:**
- Consumes : `Event` (Task 1).
- Produces :
  - `class Observer(Protocol): def emit(self, event: Event) -> None: ...` et `def close(self) -> None: ...`.
  - `class NullObserver` : `emit`/`close` no-op.
  - `class JsonlObserver(path: str | Path)` : ouvre le fichier en écriture ; `emit` écrit `json.dumps(event.as_dict(), ensure_ascii=False) + "\n"` puis `flush()` ; `close` ferme.
  - `class ConsoleObserver(stream=sys.stdout, verbose: bool = False)` : `emit` imprime UNE ligne compacte par kind (voir ci-dessous) ; tient des compteurs (tool_calls, findings par statut, facts, phases+reason) ; sur `campaign_end`, imprime le bloc **résumé** (design §5.6). `verbose` ajoute `output_snippet` sur `tool_result`.
  - `class FanoutObserver(observers: list[Observer])` : `emit`/`close` relayés à chacun.
  - `class RecordingObserver` (aide de test) : `events: list[Event]` ; `emit` append ; `close` no-op.

- [ ] **Step 1 : tests rouges**

```python
def test_jsonl_writes_one_valid_json_per_line_and_flushes(tmp_path):
    p = tmp_path / "e.jsonl"; obs = JsonlObserver(p)
    obs.emit(Event.now("tool_call", phase="web", iteration=1, tool="httpx", args={"target":"URL_001"}))
    # durabilité : lisible AVANT close (flush par ligne)
    line = p.read_text().splitlines()[0]; assert json.loads(line)["tool"] == "httpx"
    obs.close()

def test_console_compact_line_per_event(capsys):
    obs = ConsoleObserver()
    obs.emit(Event.now("tool_call", phase="web", iteration=3, tool="whatweb", args={"target":"URL_001"}))
    out = capsys.readouterr().out
    assert "whatweb" in out and "URL_001" in out and out.count("\n") == 1

def test_console_summary_on_campaign_end(capsys):
    obs = ConsoleObserver()
    for e in [Event.now("tool_call",phase="web",iteration=1,tool="httpx",args={}),
              Event.now("finding",phase="web",iteration=2,title="XSS",status="confirmed",severity="high"),
              Event.now("campaign_end",phase="web",iteration=2,findings=1,duration_s=92)]:
        obs.emit(e)
    out = capsys.readouterr().out
    assert "1" in out and "confirmed" in out and "92" in out  # récap dérivé des compteurs

def test_verbose_adds_snippet(capsys):
    ConsoleObserver(verbose=True).emit(Event.now("tool_result",phase="web",iteration=1,tool="httpx",exit_code=0,output_snippet="URL_001 [200 OK]"))
    assert "200 OK" in capsys.readouterr().out

def test_fanout_relays_to_all():
    r1, r2 = RecordingObserver(), RecordingObserver()
    FanoutObserver([r1, r2]).emit(Event.now("phase_start", phase="web", iteration=0))
    assert len(r1.events) == 1 and len(r2.events) == 1
```

- [ ] **Step 2 : lancer → échec**
- [ ] **Step 3 : implémenter `observer.py`.** Le format exact des lignes console et du bloc résumé est laissé au builder (voir design §5.2/§5.6) tant que les assertions passent ; le résumé dérive des compteurs, pas d'un recalcul.
- [ ] **Step 4 : lancer → vert**
- [ ] **Step 5 : commit** (`feat(observability): Null/Jsonl/Console/Fanout sinks with end-of-campaign summary`)

---

## Task 3 : Émission dans l'orchestrateur

**Files:**
- Modify: `lethe/orchestrator/loop.py`
- Test: `tests/orchestrator/test_loop_observer.py`

**Interfaces:**
- Consumes : `Event`, `Observer`, `NullObserver` (Tasks 1–2), `RecordingObserver` (test).
- Produces :
  - `Orchestrator(..., observer: Observer | None = None)` → `self._observer = observer or NullObserver()`.
  - privé `self._emit(kind: str, **data) -> None` : `self._observer.emit(Event.now(kind, self.state.current_phase, self.state.iteration, **data))`.
  - `run_phase` émet, dans l'ordre : `phase_start` (au début) ; pour chaque tool_use : `tool_call{tool,args}` avant `run_tool`, `tool_result{tool,exit_code,timed_out,withheld,output_snippet}` après (snippet = `result["output"][:200]`) ; `finding{title,status,severity}` à chaque finding ajouté ; `fact{kind,id}` à chaque fact ajouté ; `phase_end{phase,findings,facts,reason[,snippet]}` à la sortie.
  - **Distinction de `reason`** (la boucle actuelle confond les cas en un seul `break`) : content non parsé comme finding/fact → si `\bSTOP\b` → `reason="stop"` ; `\bPHASE_COMPLETE\b` → `reason="phase_complete"` ; sinon `reason="unparsed_content"` + `snippet=content[:200]`. Sortie par épuisement de `max_iterations` → `reason="max_iterations"`.

- [ ] **Step 1 : tests rouges** (modèle+MCP scriptés, `RecordingObserver`)

```python
def test_emits_phase_tool_and_phase_end_sequence():
    orch = _orch(obs, model_script=[_tool("httpx",{"target":"URL_001"}), "PHASE_COMPLETE"])
    orch.run_phase("web")
    kinds = [e.kind for e in obs.events]
    assert kinds[0] == "phase_start"
    assert "tool_call" in kinds and "tool_result" in kinds and kinds[-1] == "phase_end"

def test_phase_end_reason_unparsed_carries_snippet():
    orch = _orch(obs, model_script=["je réfléchis à la cible..."])
    orch.run_phase("web")
    pe = [e for e in obs.events if e.kind == "phase_end"][-1]
    assert pe.data["reason"] == "unparsed_content" and "réfléchis" in pe.data["snippet"]

def test_phase_end_reason_max_iterations():
    orch = _orch(obs, model_script=[_tool("httpx",{"target":"URL_001"})]*10, max_iter=2)
    orch.run_phase("web")
    assert [e for e in obs.events if e.kind=="phase_end"][-1].data["reason"] == "max_iterations"

def test_tool_result_snippet_is_truncated_and_from_sanitized_output():
    # output déjà en placeholders ; snippet <= 200 c.
    ...  # assert len(tool_result.data["output_snippet"]) <= 200

def test_no_observer_emits_nothing_and_runs(capsys):
    orch = _orch(observer=None, model_script=["PHASE_COMPLETE"])
    orch.run_phase("web")  # ne lève pas ; aucune sortie supplémentaire
```

- [ ] **Step 2 : lancer → échec**
- [ ] **Step 3 : implémenter l'émission + la distinction de `reason` dans `run_phase`/`__init__`.** Ne pas changer le comportement de terminaison existant (parse-first puis fin de phase) — seulement l'enrichir d'une raison et des émissions. Réutiliser une regex de signaux bornée mot (`\b(?:STOP|PHASE_COMPLETE)\b`).
- [ ] **Step 4 : lancer → vert** + `python3 -m pytest tests/orchestrator/ -q` (non-régression boucle)
- [ ] **Step 5 : commit** (`feat(orchestrator): emit observability events incl. phase-end reason`)

---

## Task 4 : Câblage campagne + CLI + anti-fuite intégration

**Files:**
- Modify: `lethe/campaign.py`, `lethe/cli.py`
- Test: `tests/test_campaign_observer.py`, `tests/test_cli.py` (ajouts)

**Interfaces:**
- Consumes : `Orchestrator(observer=...)` (Task 3), `ConsoleObserver`/`JsonlObserver`/`FanoutObserver`/`NullObserver` (Task 2), `Event` (Task 1), `detect` (`lethe.gateway.tokenizer`).
- Produces :
  - `run_campaign(..., observer: Observer | None = None)` : passe `observer` à `Orchestrator` ; sur `ContextBudgetError` émet `refused{message}` (avant purge+propagation) ; en fin normale émet `campaign_end{findings, duration_s}` (la durée vit ici). `observer or NullObserver()`.
  - `cli.py` : flags `--quiet` (store_true), `--verbose`/`-v` (store_true), `--events` (Path, défaut = `<report>` avec suffixe `.events.jsonl`). Construit `FanoutObserver([... ConsoleObserver(verbose=…) sauf si --quiet, JsonlObserver(events_path) ...])`, le passe à `run_campaign`, et appelle `observer.close()` dans le `finally` existant.

- [ ] **Step 1 : tests rouges**

```python
def test_campaign_end_and_refused_emitted(monkeypatch):
    obs = RecordingObserver()
    # run normal -> campaign_end avec duration_s
    res = run_campaign(Scope(targets=["http://t.example"]), model=_stub(num_ctx=65536), observer=obs)
    assert any(e.kind == "campaign_end" and "duration_s" in e.data for e in obs.events)
    # num_ctx minuscule -> refused émis avant la levée
    obs2 = RecordingObserver()
    with pytest.raises(ContextBudgetError):
        run_campaign(Scope(targets=["http://t.example"]), model=_stub(num_ctx=128), observer=obs2)
    assert any(e.kind == "refused" for e in obs2.events)

def test_jsonl_has_no_real_value_adversarial(tmp_path):
    # Review Focus #1 + obs id 1 : sorties d'outils (mockées) truffées de placeholders
    # qui MIMENT des vraies valeurs ; le JSONL complet doit être detect()-propre.
    p = tmp_path / "e.jsonl"
    _run_scripted_campaign_writing_jsonl(p, tool_outputs=[
        "URL_001 [200 OK] IP[IP_PRIVATE_001] host HOST_INTERNAL_002 user USER_001",
        "found CRED_001 at URL_001/admin",
    ])
    blob = p.read_text()
    assert detect(blob) == []            # aucune vraie valeur
    # contrôle négatif : le test mord vraiment
    assert detect("http://10.0.0.5/x") != []

def test_jsonl_survives_a_mid_run_exception(tmp_path):
    # Review Focus #2 : la campagne lève après 1 itération -> JSONL valide avec l'événement d'avant
    p = tmp_path / "e.jsonl"
    with pytest.raises(Exception):
        _run_campaign_that_raises_after_one_tool(p)
    lines = [l for l in p.read_text().splitlines() if l.strip()]
    assert lines and all(json.loads(l) for l in lines)

def test_quiet_silences_console_but_keeps_jsonl(capsys, tmp_path):
    # Review Focus #4
    _run_cli(["run","--scope",_scope(tmp_path),"--quiet","--events",str(tmp_path/"e.jsonl"), ...stub...])
    assert capsys.readouterr().out.strip() == "" or "Rapport" in capsys.readouterr().out  # pas de flux d'événements
    assert (tmp_path/"e.jsonl").exists()

def test_events_path_defaults_from_report():
    # --report rapport.md -> events par défaut rapport.events.jsonl
    ...
```

- [ ] **Step 2 : lancer → échec**
- [ ] **Step 3 : implémenter le câblage `campaign.py` + les flags/fan-out `cli.py`.** `campaign_end`/`refused` émis exactement là où la durée et l'exception sont connues ; `observer.close()` dans le `finally`. Dérivation du chemin events depuis `--report` (remplacer le suffixe par `.events.jsonl`).
- [ ] **Step 4 : lancer → vert** + `python3 -m pytest -q` (868 + nouveaux, tout vert)
- [ ] **Step 5 : commit** (`feat(campaign,cli): wire observability sinks, flags, campaign_end/refused`)

---

## Acceptation (design §6) → couverture
- §6.1 séquence d'événements → Task 3.
- §6.2 JSONL valide + live → Task 2 (flush) + Task 4 (survie au crash).
- §6.3 flux live lisible + `--quiet`/`-v` → Task 2 + Task 4.
- §6.4 anti-fuite `detect()` sur le JSONL (+ contrôle négatif) → Task 4.
- §6.5 opt-in (NullObserver) → Task 3 + Task 4.
- §6.6 `phase_end.reason` (+ snippet unparsed) → Task 3.
- §6.7 résumé de fin → Task 2.
- §6.8 non-régression 868 → Task 4 step 4.
