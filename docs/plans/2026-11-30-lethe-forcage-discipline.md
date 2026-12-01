<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Forçage de la discipline opératoire — Plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Forcer en code la progression de la campagne (anti-doublon, gating de phase, anti-note-spam) pour qu'un modèle local cesse de boucler/note-spammer et atteigne la découverte de contenu puis l'exploitation.

**Architecture:** Trois gardes insérées dans la boucle `Orchestrator.run_phase` et `_execute_tool` de `lethe/orchestrator/loop.py`. Elles communiquent avec le modèle par un canal unique `CampaignState.corrections` (messages `user` injectés par `_build_messages` après l'historique et avant le contrat, consommés à chaque tour). `max_iterations` reste le seul plafond de terminaison.

**Tech Stack:** Python 3.12, pytest. Pas de dépendance nouvelle.

**Spec:** `docs/design/2026-11-30-lethe-forcage-discipline-design.md`

## Global Constraints

- En-tête SPDX `# SPDX-License-Identifier: AGPL-3.0-or-later` en tête de tout fichier .py créé.
- Messages correctifs = chaînes statiques en dur, aucune vraie valeur (detect()-propres).
- Les 957 tests existants restent verts ; commande de test : `python3 -m pytest -x`.
- Tout le forçage vit dans `lethe/orchestrator/loop.py` ; routage findings/facts, MCP, vault, mémoire inchangés.
- Seuils = constantes de module ; `MAX_CONSECUTIVE_FACTS = 3`, `CONTENT_DISCOVERY_TOOLS = {"feroxbuster", "ffuf", "katana"}`.

## Review Focus

- **Outil de découverte de contenu qui échoue (`exit_code != 0`)** : doit quand même **ouvrir** la porte G2 (sinon spin jusqu'à `max_iterations`). Le critère est « a tourné », pas « a réussi ». → testé en Task 3.
- **Alternance des rôles / confidentialité après injection d'une correction** : une correction injectée ne doit pas créer deux `user` consécutifs (déjà fusionnés) ni porter de vraie valeur. → testé en Task 1.
- **Deux gardes dans un même tour** : impossible par construction (un `complete()` → un seul chemin tool/finding/fact/fin), donc aucune correction composée à gérer. Documenté, pas de test dédié.
- **Re-run légitime d'un outil bloqué par G1** : conséquence assumée du tout-forcer (un ré-appel identique est refusé). Documenté, pas de test.

---

### Task 1: Canal de correction (`CampaignState.corrections` + injection)

**Files:**
- Modify: `lethe/orchestrator/loop.py` (dataclass `CampaignState` ~122 ; `_build_messages` ~150 ; `run_phase` boucle ~297)
- Test: `tests/orchestrator/test_discipline_guards.py` (créer)

**Interfaces:**
- Produces: `CampaignState.corrections: list[str]` (champ, `default_factory=list`). `_build_messages` injecte chaque correction en attente comme `{"role": "user", "content": <texte>}` **après** la queue d'historique et **avant** `TOOL_USE_CONTRACT`. `run_phase` vide `self.state.corrections` juste après `messages = self._build_messages(role)`.

- [ ] **Step 1: Écrire le test qui échoue** — dans `test_discipline_guards.py`, réutiliser les doubles de `test_loop_facts.py` (importer `_orch_empty`-équivalents ou recréer `_ScriptedModel`/`_Mcp`/`_state`).

```python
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
```

- [ ] **Step 2: Lancer le test → échec** — `python3 -m pytest tests/orchestrator/test_discipline_guards.py -x -q`. Attendu : FAIL (champ `corrections` absent).

- [ ] **Step 3: Implémenter** — ajouter `corrections: list[str] = field(default_factory=list)` à `CampaignState` ; dans `_build_messages`, après la boucle `tail` et avant l'`append` de `TOOL_USE_CONTRACT`, ajouter `for c in self.state.corrections: messages.append({"role": "user", "content": c})`.

- [ ] **Step 4: Lancer le test → succès** — même commande. Attendu : PASS.

- [ ] **Step 5: Test d'intégration de la consommation** — ajouter :

```python
def test_corrections_cleared_after_build_in_run_phase():
    # un modèle qui termine tout de suite ; on vérifie que corrections est vidé après le 1er build
    orch = _orch_with_scripted_model(["PHASE_COMPLETE"])
    orch.state.corrections.append("X")
    orch.run_phase("web")
    assert orch.state.corrections == []
```

- [ ] **Step 6: Implémenter la consommation** — dans `run_phase`, juste après `messages = self._build_messages(role)`, ajouter `self.state.corrections.clear()`.

- [ ] **Step 7: Lancer les deux tests → succès**, puis la suite complète `python3 -m pytest -q`.

- [ ] **Step 8: Commit** — `git add lethe/orchestrator/loop.py tests/orchestrator/test_discipline_guards.py && git commit -m "feat(orchestrator): canal de correction injecté dans le prompt"`

---

### Task 2: G1 — Anti-doublon d'appels d'outils

**Files:**
- Modify: `lethe/orchestrator/loop.py` (`CampaignState` ; `_execute_tool` ~247)
- Test: `tests/orchestrator/test_discipline_guards.py`

**Interfaces:**
- Consumes: `CampaignState.corrections` (Task 1).
- Produces: `CampaignState.executed_tool_sigs: set[str]` (`default_factory=set`). Signature = `f"{name}:{json.dumps(args, sort_keys=True, ensure_ascii=False)}"`. `_execute_tool` : si la signature est déjà dans `executed_tool_sigs`, **ne pas** exécuter ni toucher `tool_history` ; émettre `tool_call` avec `withheld=["duplicate"]` et pousser une correction ; sinon exécuter normalement puis enregistrer la signature.

- [ ] **Step 1: Écrire le test qui échoue**

```python
def test_duplicate_tool_call_is_not_re_executed_and_pushes_correction():
    orch = _orch_empty()
    orch._execute_tool("whatweb", {"target": "URL_001"})
    orch._execute_tool("whatweb", {"target": "URL_001"})  # doublon
    # un seul passage réel dans l'historique
    assert len(orch.state.tool_history) == 1
    # une correction a été poussée pour le doublon
    assert any("double" in c.lower() or "déjà" in c.lower() for c in orch.state.corrections)
```

- [ ] **Step 2: Lancer → échec** (aujourd'hui `_execute_tool` exécute toujours, `tool_history` aurait 2 entrées).

- [ ] **Step 3: Implémenter** — ajouter `executed_tool_sigs: set[str] = field(default_factory=set)` ; au début de `_execute_tool`, calculer la signature ; si déjà vue, émettre l'événement `tool_call` (`withheld=["duplicate"]`), `self.state.corrections.append(<texte doublon>)`, et `return` ; sinon, après l'exécution, `self.state.executed_tool_sigs.add(sig)`.

- [ ] **Step 4: Lancer → succès**, puis suite complète.

- [ ] **Step 5: Commit** — `git commit -m "feat(orchestrator): G1 anti-doublon d'appels d'outils"`

---

### Task 3: G2 — Gating de phase (découverte de contenu obligatoire)

**Files:**
- Modify: `lethe/orchestrator/loop.py` (constantes de module ; `CampaignState` ; `_execute_tool` ; chemin de clôture de `run_phase` ~339-349)
- Test: `tests/orchestrator/test_discipline_guards.py`

**Interfaces:**
- Consumes: `CampaignState.corrections` ; `_execute_tool` (Task 2).
- Produces: constante `CONTENT_DISCOVERY_TOOLS = {"feroxbuster", "ffuf", "katana"}` ; `CampaignState.content_discovery_done: bool = False`, mis à `True` dans `_execute_tool` dès qu'un outil de ce set **est exécuté** (quel que soit `exit_code`). Dans `run_phase`, au moment du `break` de fin avec `reason in {"stop", "phase_complete"}` et `content_discovery_done is False` : pousser une correction de gating et `continue` au lieu de `break`.

- [ ] **Step 1: Écrire le test qui échoue — clôture prématurée bloquée**

```python
def test_phase_complete_blocked_until_content_discovery_runs():
    # whatweb (pas découverte), puis PHASE_COMPLETE, puis feroxbuster, puis PHASE_COMPLETE
    orch = _orch_with_scripted_model([
        '{"name":"whatweb","arguments":{"target":"URL_001"}}',
        "PHASE_COMPLETE",                                   # doit être bloqué
        '{"name":"feroxbuster","arguments":{"target":"URL_001"}}',
        "PHASE_COMPLETE",                                   # doit conclure
    ])
    orch.run_phase("web")
    # une correction de gating a été émise au moins une fois
    # (on l'observe via l'historique d'événements ou un flag ; ici : la phase n'a PAS fini au 1er PHASE_COMPLETE)
    sigs = [h["call"]["name"] for h in orch.state.tool_history]
    assert "feroxbuster" in sigs  # la boucle a continué jusqu'à lancer ferox
```

- [ ] **Step 2: Lancer → échec** (aujourd'hui le 1er `PHASE_COMPLETE` termine la phase avant ferox).

- [ ] **Step 3: Implémenter** — constante + champ ; dans `_execute_tool`, après exécution, `if tool_name in CONTENT_DISCOVERY_TOOLS: self.state.content_discovery_done = True` ; dans `run_phase`, remplacer le `break` du bloc fin-de-phase par : si `reason in {"stop","phase_complete"}` et non `content_discovery_done`, `self.state.corrections.append(<texte gating>)` puis `continue` ; sinon `break`.

- [ ] **Step 4: Test de non-régression — campagne saine conclut**

```python
def test_healthy_campaign_still_ends_after_content_discovery():
    orch = _orch_with_scripted_model([
        '{"name":"feroxbuster","arguments":{"target":"URL_001"}}',
        "PHASE_COMPLETE",
    ])
    findings = orch.run_phase("web")
    assert orch.state.iteration < orch.state.max_iterations  # a fini avant le plafond
```

- [ ] **Step 5: Test Review-Focus — un ferox qui échoue ouvre quand même la porte**

```python
def test_failed_content_discovery_tool_still_opens_the_gate():
    class _McpFail(_Mcp):
        def run_tool(self, name, args):
            return {"output": "boom", "exit_code": 1}
    orch = Orchestrator(_ScriptedModel([
        '{"name":"feroxbuster","arguments":{"target":"URL_001"}}',
        "PHASE_COMPLETE",
    ]), _McpFail(), _state(), vault=PrivacyVault("t"))
    orch.run_phase("web")
    assert orch.state.content_discovery_done is True
    assert orch.state.iteration < orch.state.max_iterations
```

- [ ] **Step 6: Lancer les 3 tests → succès**, puis suite complète.

- [ ] **Step 7: Commit** — `git commit -m "feat(orchestrator): G2 gating de phase sur la découverte de contenu"`

---

### Task 4: G3 — Anti-note-spam

**Files:**
- Modify: `lethe/orchestrator/loop.py` (`CampaignState` ; `_execute_tool` ; chemin `fact` de `run_phase` ~327-332)
- Test: `tests/orchestrator/test_discipline_guards.py`

**Interfaces:**
- Consumes: `CampaignState.corrections` ; `MAX_CONSECUTIVE_FACTS` (constante de module).
- Produces: `CampaignState.consecutive_facts: int = 0`. Incrémenté avant d'ajouter un fait ; si `consecutive_facts > MAX_CONSECUTIVE_FACTS`, **ne pas** ajouter au graphe, pousser une correction, `continue`. Remis à 0 dans `_execute_tool` (exécution réelle) et dans le chemin `finding`.

- [ ] **Step 1: Écrire le test qui échoue**

```python
def test_facts_capped_after_max_consecutive():
    facts = ['{"kind":"note","data":{"i":"%d"}}' % i for i in range(MAX_CONSECUTIVE_FACTS + 2)]
    orch = _orch_with_scripted_model(facts + ["PHASE_COMPLETE"])
    orch.run_phase("web")
    assert len(orch.graph.facts()) == MAX_CONSECUTIVE_FACTS  # les suivants refusés
    assert any("outil" in c.lower() for c in orch.state.corrections)

def test_tool_execution_resets_the_fact_counter():
    seq = (['{"kind":"note","data":{"i":"a"}}'] * MAX_CONSECUTIVE_FACTS
           + ['{"name":"feroxbuster","arguments":{"target":"URL_001"}}']
           + ['{"kind":"note","data":{"i":"b"}}', "PHASE_COMPLETE"])
    orch = _orch_with_scripted_model(seq)
    orch.run_phase("web")
    assert len(orch.graph.facts()) == MAX_CONSECUTIVE_FACTS + 1  # le dernier passe après reset
```

- [ ] **Step 2: Lancer → échec** (aujourd'hui tous les faits passent).

- [ ] **Step 3: Implémenter** — champ `consecutive_facts` ; dans le chemin `fact`, `self.state.consecutive_facts += 1` ; si `> MAX_CONSECUTIVE_FACTS`, `self.state.corrections.append(<texte note-spam>)`, `continue` sans `graph.add` ; sinon ajouter comme avant. Dans `_execute_tool` (exécution réelle) et le chemin `finding`, `self.state.consecutive_facts = 0`.

- [ ] **Step 4: Lancer les deux tests → succès**, puis suite complète.

- [ ] **Step 5: Commit** — `git commit -m "feat(orchestrator): G3 anti-note-spam"`

---

### Task 5: Validation réelle (run de benchmark #11)

**Files:**
- Modify: `Benchmark Léthé — résultats.md` (nouvelle ligne + bloc détail)

**Interfaces:**
- Consumes: le binaire `lethe` avec Tasks 1–4 intégrées.

- [ ] **Step 1: Lancer une campagne réelle** — `qwen2.5:32b-instruct`, `--num-ctx 20000 --max-iter 30 --no-memory`, cible Juice Shop (scope dans le scratchpad), vers un rapport `rapport11.*`.

- [ ] **Step 2: Relever** outils exécutés, facts, findings, découverte de contenu atteinte ou non, sortie de boucle, durée.

- [ ] **Step 3: Consigner** le run #11 dans le benchmark (table + détail + mise à jour de l'interprétation : le forçage change-t-il le résultat ?).

- [ ] **Step 4: Commit** — `git commit -m "docs(benchmark): run #11 qwen2.5:32b-instruct avec forçage de discipline"`

---

## Notes d'exécution

- Toutes les tâches touchent le **même fichier** (`loop.py`) et partagent le canal `corrections` (Task 1) : exécution **séquentielle** obligatoire, Task 1 d'abord.
- Après chaque tâche : `python3 -m pytest -q` doit rester vert (957 + nouveaux).
- Branche : partir d'une branche dédiée (pas `master`) — l'arbre porte déjà le relicensing AGPL + le fix `_coalesce_same_role` non commités ; en parler à l'utilisateur avant de committer (voir handoff).
