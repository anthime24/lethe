# Fact graph typé + KB offline + budget de contexte — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Donner au modèle une mémoire de travail typée et corrélable (fact graph), un savoir générique offline interrogeable (KB via l'outil MCP `kb_search`), et un budget de contexte explicite qui refuse de démarrer plutôt que de tronquer le prompt en silence.

**Architecture:** Trois ajouts couplés à Léthé v1. (1) Le modèle émet des *facts* typés en forme placeholder via le canal JSON des findings ; un `FactGraph` intra-campagne les stocke derrière un garde anti-fuite et les rend comme contexte structuré, en remplacement de `EpisodicMemory`. (2) Une `KnowledgeBase` offline (stdlib, 1 JSON/entrée) exposée par l'outil MCP `kb_search`, qui court-circuite le pipeline gateway/guard (lecture locale pure). (3) Un préflight de budget de contexte mesure le prompt système + schémas d'outils au démarrage, fixe `num_ctx`, refuse de démarrer si le minimum n'est pas tenu, et protège les règles d'usage des outils de l'éviction.

**Tech Stack:** Python 3.12+, stdlib (json, re, pathlib), `cryptography` (vault existant), `httpx` (ModelClient existant), pytest/ruff/pyright. Aucune nouvelle dépendance.

**Spec:** `docs/design/2026-11-18-lethe-factgraph-kb-design.md`

## Global Constraints

- En-tête `# SPDX-License-Identifier: Apache-2.0` en première ligne de chaque nouveau fichier `.py`.
- **Clean-room** : aucune ligne copiée de sapper-v2 ; concepts réimplémentés, contenu KB original.
- **Facts en forme placeholder uniquement** : tout texte de fact (valeurs `data` + `description`) passe par le garde anti-fuite avant stockage ; un placeholder résiduel est légitime (mémoire de travail), une valeur réelle ne l'est jamais.
- **KB sans dépendance** : stdlib seule ; recherche token-overlap ; aucune entrée ne contient de valeur réelle.
- **Dégrade plutôt que bloquer** pour les facts (un fact rejeté est abandonné + une `note` enregistrée) ; **refuse de démarrer** pour le budget de contexte (blocage au démarrage, avant tout travail).
- **Pas de régression** : les 766 tests existants passent toujours ; chaque nouveau composant a sa propre batterie.
- Les valeurs de `FindingStatus` sont en minuscules (`exploited`/`confirmed`/`unconfirmed`) ; `TOOLS` est un `dict[str, ToolDef]`.

## Review Focus

1. **Secret non-régex collé à un token** (ex. `user=ACME_LABEL` où un label interne vault est collé par ponctuation) : `verify_lesson` ne découpe qu'aux espaces et le manquerait. Attendu : le garde des facts découpe aussi aux frontières de mot (`\W+`) et rejette le token via fingerprint. Résiduel accepté (secret non-détectable collé sans séparateur) documenté — le modèle n'a de toute façon jamais le clair. → test dans Task 2.
2. **Rendu du graphe non borné** : un graphe de centaines de facts ne doit pas faire exploser la fenêtre qu'il est censé respecter. Attendu : `render()` est borné (cap par kind + cap global en tokens). → test dans Task 3.
3. **`kb_search` qui contourne le guard — et seulement lui** : si le flag `local` manque, un outil réel passerait sans guard. Attendu : `kb_search` (local) court-circuite ; un outil non-local reste soumis au pipeline exfil/gateway/guard. → test dans Task 7.
4. **`num_ctx` plus petit que le prompt système seul** : cas pathologique. Attendu : refus de démarrer avec message nommant requis vs disponible. → test dans Task 1.
5. **Fact JSON malformé / kind inconnu** : `{"kind":"wizard",...}`, `data` absent, JSON tronqué. Attendu : dégrade (note ou ignore), jamais de crash de la boucle. → test dans Task 3.

---

## Task 1: Préflight de budget de contexte (mesure + refus franc)

Établit `num_ctx` et les valeurs de budget dont les tâches suivantes dérivent. Fait en premier (décision A : mesurer la fenêtre avant d'y injecter le graphe).

**Files:**
- Modify: `lethe/model/client.py` (ajout `num_ctx`)
- Modify: `lethe/model/context.py` (ajout `ContextBudgetError`, `required_context_tokens`, `check_context_budget`, `preflight_context`)
- Modify: `lethe/campaign.py` (appel du préflight avant la boucle)
- Test: `tests/model/test_context_budget.py`

**Interfaces:**
- Consumes: `estimate_tokens` (context.py), `McpServer.list_tools`, `load_role` (orchestrator/roles.py).
- Produces:
  - `ModelClient(..., num_ctx: int = 8192)` exposant `self.num_ctx: int`.
  - `class ContextBudgetError(RuntimeError)`.
  - `required_context_tokens(system_prompt: str, tool_schemas: list[dict], *, result_turns: int = 6, per_turn_tokens: int = 4000, graph_kb_margin_tokens: int = 2000) -> int`.
  - `check_context_budget(required: int, num_ctx: int) -> None` (lève `ContextBudgetError` si `required > num_ctx`, message nommant les deux nombres).
  - `preflight_context(model, mcp, role_name: str = "web") -> int` (charge le rôle, `mcp.list_tools()`, calcule `required`, appelle `check_context_budget(required, model.num_ctx)`, retourne `required`).

- [ ] **Step 1: Write the failing tests**

```python
def test_required_tokens_grows_with_turns():
    base = required_context_tokens("sys prompt", [{"name":"nmap"}], result_turns=2)
    more = required_context_tokens("sys prompt", [{"name":"nmap"}], result_turns=6)
    assert more > base

def test_check_budget_passes_when_fits():
    check_context_budget(required=5000, num_ctx=8192)  # no raise

def test_check_budget_refuses_and_names_numbers():
    with pytest.raises(ContextBudgetError) as e:
        check_context_budget(required=20000, num_ctx=4096)
    assert "20000" in str(e.value) and "4096" in str(e.value)

def test_num_ctx_smaller_than_system_prompt_refuses():
    huge = "x" * 40000  # ~10000 tokens, prompt alone
    req = required_context_tokens(huge, [], result_turns=0, graph_kb_margin_tokens=0)
    with pytest.raises(ContextBudgetError):
        check_context_budget(req, num_ctx=4096)

def test_model_client_exposes_num_ctx():
    assert ModelClient(num_ctx=16384).num_ctx == 16384
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/model/test_context_budget.py -v`
Expected: FAIL (names not defined).

- [ ] **Step 3: Implement the budget functions and `num_ctx`**

- Add `num_ctx: int = 8192` to `ModelClient.__init__`, store as `self.num_ctx`; include it engine-side as `payload["options"] = {"num_ctx": self.num_ctx}` only when set (one-line comment: Ollama consomme `options.num_ctx` ; pour vLLM c'est un flag de lancement, clé inoffensive côté mock).
- `required_context_tokens`: `estimate_tokens(system_prompt)` + `estimate_tokens(json.dumps(tool_schemas))` + `result_turns * per_turn_tokens` + `graph_kb_margin_tokens`.
- `check_context_budget`: raise `ContextBudgetError(f"num_ctx trop petit : requis {required} tokens, disponible {num_ctx} — augmentez num_ctx ou réduisez le prompt/les outils.")` if `required > num_ctx`.
- `preflight_context`: compose `f"{role.system_prompt}\n\n{role.methodology}"`, call the two above.

- [ ] **Step 4: Wire the preflight into `run_campaign`**

In `campaign.py`, after `orchestrator = Orchestrator(...)` and before `orchestrator.run_campaign()`, call `preflight_context(model, mcp)`. Let `ContextBudgetError` propagate (abort before any tool runs). Add a test `test_run_campaign_aborts_on_tiny_num_ctx` using a `ModelClient`-like stub with `num_ctx=256` and asserting `ContextBudgetError`.

- [ ] **Step 5: Run tests to verify they pass**

Run: `pytest tests/model/test_context_budget.py tests/test_campaign.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add lethe/model/client.py lethe/model/context.py lethe/campaign.py tests/model/test_context_budget.py
git commit -m "feat(context): explicit num_ctx budget preflight, refuse-to-start on overflow"
```

---

## Task 2: Garde anti-fuite des facts (`verify_fact_text`)

Composant de la frontière de confidentialité → acceptation **adversariale/fuzz**, pas seulement nominale.

**Files:**
- Modify: `lethe/memory/verify.py` (ajout `verify_fact_text`)
- Test: `tests/memory/test_verify_fact_text.py`

**Interfaces:**
- Consumes: `detect` et `PLACEHOLDER_ANY_RE` (gateway/tokenizer), `PrivacyVault.known_fingerprints`/`fingerprint` (gateway/vault), `_IP_RE` (verify.py existant).
- Produces: `verify_fact_text(text: str, vault: PrivacyVault) -> list[str]` — liste de raisons de rejet (vide = sûr). Checks : (2) valeur vault connue via fingerprint sur tokens découpés aux frontières `\W+`, (3) `detect()` (IP/email/URL/host/domaine/path), (4) IP littérale. **Pas** de check placeholder (les placeholders sont légitimes dans un fact).

- [ ] **Step 1: Write the failing tests (nominal + adversarial corpus + fuzz)**

```python
def test_placeholder_only_fact_is_safe():
    v = PrivacyVault("t")
    assert verify_fact_text("host=HOST_INTERNAL_001 port=8080", v) == []

def test_literal_ip_rejected():
    v = PrivacyVault("t")
    assert verify_fact_text("host=10.0.0.5", v) != []

def test_detectable_values_rejected():
    v = PrivacyVault("t")
    for bad in ["admin@corp.local", "http://corp.local/x", "corp.local"]:
        assert verify_fact_text(bad, v) != [], bad

def test_known_vault_value_glued_by_punctuation_rejected():
    # Review Focus #1 : label interne non-régex, collé par ponctuation
    v = PrivacyVault("t")
    v.register("acme-internal", Category.HOST_INTERNAL)
    assert verify_fact_text("user=acme-internal", v) != []

ADVERSARIAL = [
    "ip=192.168.1.1", "2001:db8::1", "note=see admin@x.local",
    "cred=root:toor@10.0.0.1", "url https://x.corp/a/b", "x.corp:8443/etc/passwd",
]
@pytest.mark.parametrize("payload", ADVERSARIAL)
def test_adversarial_corpus_all_rejected(payload):
    assert verify_fact_text(payload, PrivacyVault("t")) != [], payload

def test_fuzz_no_real_value_survives():
    import random, string
    v = PrivacyVault("t")
    secret = "zeta-secret-77"; v.register(secret, Category.USER)
    rng = random.Random(1234)
    for _ in range(500):
        noise = "".join(rng.choice(string.ascii_letters + " =/:.-") for _ in range(rng.randint(0, 20)))
        sep = rng.choice(["", " ", "=", ":", "/", "-"])
        text = f"{noise}{sep}{secret}{sep}{noise}"
        assert verify_fact_text(text, v) != [], text
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/memory/test_verify_fact_text.py -v`
Expected: FAIL (`verify_fact_text` not defined).

- [ ] **Step 3: Implement `verify_fact_text`**

Reuse the body of `verify_lesson` minus the `PLACEHOLDER_ANY_RE` check; replace `text.split()` with `re.split(r"\W+", text)` for the fingerprint loop (catches punctuation-glued secrets). Keep `detect()` and `_IP_RE` checks. One line note in the docstring: le résiduel (secret non-détectable collé **sans** séparateur) n'est pas couvert ici — garantie primaire : le modèle n'émet que des placeholders.

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/memory/test_verify_fact_text.py -v`
Expected: PASS (including the 500-iteration fuzz and the full adversarial corpus).

- [ ] **Step 5: Commit**

```bash
git add lethe/memory/verify.py tests/memory/test_verify_fact_text.py
git commit -m "feat(memory): verify_fact_text anti-leak guard for working-memory facts"
```

---

## Task 3: `FactGraph` typé

**Files:**
- Create: `lethe/memory/factgraph.py`
- Test: `tests/memory/test_factgraph.py`

**Interfaces:**
- Consumes: `verify_fact_text` (Task 2), `PrivacyVault`, `estimate_tokens` (context.py).
- Produces:
  - `@dataclass Fact: id: str; kind: str; data: dict[str, str]; description: str = ""; source: str | None = None`.
  - `FACT_KINDS = {"host","service","cred","vuln","loot","flag","note"}`.
  - `class FactGraph` with:
    - `add(fact_draft: dict, vault: PrivacyVault) -> Fact` — valide `kind` (inconnu → `note`), passe `" ".join(data.values()) + " " + description` par `verify_fact_text`; si raisons non vides → **dégrade** : stocke et retourne une `Fact(kind="note", ...)` décrivant le rejet (jamais l'exception) ; sinon alloue un id (`f"{kind}-{n:03d}"`) et stocke.
    - `facts(kind: str | None = None) -> list[Fact]`.
    - `render(max_per_kind: int = 8, max_tokens: int = 1500) -> str` — groupé par kind, au plus `max_per_kind` facts récents par kind, tronqué pour rester `<= max_tokens` (via `estimate_tokens`).
    - `clear() -> None`.

- [ ] **Step 1: Write the failing tests**

```python
def test_add_valid_fact_stored_and_rendered():
    g, v = FactGraph(), PrivacyVault("t")
    f = g.add({"kind":"service","data":{"host":"HOST_INTERNAL_001","port":"8080"}}, v)
    assert f.kind == "service" and g.facts("service") == [f]
    assert "HOST_INTERNAL_001" in g.render()

def test_unknown_kind_becomes_note():
    g, v = FactGraph(), PrivacyVault("t")
    assert g.add({"kind":"wizard","data":{"x":"PLACEHOLDER_001"}}, v).kind == "note"

def test_leaking_fact_degraded_to_note_not_raised():  # Review Focus #5 + degrade doctrine
    g, v = FactGraph(), PrivacyVault("t")
    f = g.add({"kind":"cred","data":{"host":"10.0.0.9"}}, v)
    assert f.kind == "note" and not any("10.0.0.9" in x.description for x in g.facts())

def test_malformed_draft_does_not_crash():  # Review Focus #5
    g, v = FactGraph(), PrivacyVault("t")
    for bad in [{}, {"kind":"host"}, {"data":{"a":"b"}}]:
        g.add(bad, v)  # no exception

def test_correlation_by_kind():
    g, v = FactGraph(), PrivacyVault("t")
    g.add({"kind":"cred","data":{"host":"HOST_INTERNAL_001","user":"USER_001"}}, v)
    g.add({"kind":"service","data":{"host":"HOST_INTERNAL_001","port":"22"}}, v)
    hosts = {f.data.get("host") for f in g.facts("cred")} & {f.data.get("host") for f in g.facts("service")}
    assert "HOST_INTERNAL_001" in hosts

def test_render_bounded_on_many_facts():  # Review Focus #2
    g, v = FactGraph(), PrivacyVault("t")
    for i in range(500):
        g.add({"kind":"service","data":{"host":f"HOST_INTERNAL_{i:03d}"}}, v)
    assert estimate_tokens(g.render()) <= 1500
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/memory/test_factgraph.py -v`
Expected: FAIL (module missing).

- [ ] **Step 3: Implement `factgraph.py`**

Per the Interfaces block. `add` wraps parsing defensively (`isinstance(fact_draft.get("data"), dict)` else `{}`); the rejection note's description must itself be placeholder-safe (name the reasons, not the offending value).

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/memory/test_factgraph.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add lethe/memory/factgraph.py tests/memory/test_factgraph.py
git commit -m "feat(memory): typed FactGraph working memory with guarded add and bounded render"
```

---

## Task 4: Intégration orchestrateur (émission de facts + anti-éviction)

**Files:**
- Modify: `lethe/orchestrator/loop.py`
- Test: `tests/orchestrator/test_loop_facts.py`

**Interfaces:**
- Consumes: `FactGraph` (Task 3), `PrivacyVault`, `ModelClient.num_ctx` (Task 1).
- Produces:
  - `Orchestrator(model, mcp, state, vault: PrivacyVault | None = None, context_budget: int = 24000)` exposant `self.graph: FactGraph`.
  - `_parse_fact(text: str) -> dict | None` (retourne le draft si `isinstance(data, dict) and "kind" in data and "data" in data`).
  - `_build_messages` : injecte `self.graph.render()` comme message `user` structuré, et **ré-ajoute les règles d'usage des outils en dernier message** à chaque tour (anti-éviction). `tool_history` conservé mais resserré.

- [ ] **Step 1: Write the failing tests**

```python
def test_model_fact_json_routed_to_graph():
    # un contenu {"kind":"service","data":{...}} atterrit dans graph, pas dans findings
    orch = _orch_with_scripted_model(['{"kind":"service","data":{"host":"HOST_INTERNAL_001"}}', "STOP"])
    orch.run_phase("web")
    assert orch.graph.facts("service") and orch.state.findings == []

def test_finding_json_still_routed_to_findings():
    orch = _orch_with_scripted_model(['{"title":"XSS","evidence":"PLACEHOLDER_001 reflects"}', "STOP"])
    orch.run_phase("web")
    assert len(orch.state.findings) == 1

def test_build_messages_injects_graph_render():
    orch = _orch_empty(); orch.graph.add({"kind":"flag","data":{"val":"FLAG_001"}}, orch._vault)
    msgs = orch._build_messages(_web_role())
    assert any("FLAG_001" in m["content"] for m in msgs)

def test_tool_rules_reappended_last_each_turn():  # Review Focus-adjacent, acceptance 6.8
    orch = _orch_empty()
    for _ in range(30):  # window slides
        orch.state.tool_history.append({"call":{"name":"nmap"}, "output":"x"*100})
    msgs = orch._build_messages(_web_role())
    assert "tool" in msgs[-1]["content"].lower()  # tool-use contract is the last message
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/orchestrator/test_loop_facts.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement the integration**

- Add `vault` param; `self._vault = vault`; `self.graph = FactGraph()`.
- In `run_phase`, after the `_parse_finding` branch misses, try `_parse_fact`; on a draft call `self.graph.add(draft, self._vault)` and `continue`.
- In `_build_messages`: append `{"role":"user","content": "## Mémoire de travail (faits)\n" + self.graph.render()}` after the state summary; keep a shortened `tool_history` tail; make the final message a compact **tool-use contract** string (how to call a tool, report a finding, emit a fact, say PHASE_COMPLETE/STOP) so it sits last and survives eviction. Derive the tail length / per-output cap from `getattr(self._model, "num_ctx", None)` when present, else keep 24000.

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/orchestrator/test_loop_facts.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add lethe/orchestrator/loop.py tests/orchestrator/test_loop_facts.py
git commit -m "feat(orchestrator): route model-emitted facts to FactGraph, inject render, anti-eviction tool rules"
```

---

## Task 5: Câblage campagne (FactGraph remplace EpisodicMemory)

**Files:**
- Modify: `lethe/campaign.py`
- Test: `tests/test_campaign.py` (ajouts)

**Interfaces:**
- Consumes: `Orchestrator(..., vault=...)` (Task 4), `FactGraph` (via orchestrator).
- Produces: `run_campaign` construit `Orchestrator(model=model, mcp=mcp, state=state, vault=vault)` ; purge le graphe à l'interruption ; `EpisodicMemory` retiré du flux (import et usage supprimés).

- [ ] **Step 1: Write the failing test**

```python
def test_campaign_passes_vault_to_orchestrator_and_has_graph(monkeypatch):
    captured = {}
    class Spy(Orchestrator):
        def run_campaign(self):
            captured["vault"] = self._vault; captured["has_graph"] = hasattr(self, "graph"); return []
    monkeypatch.setattr("lethe.campaign.Orchestrator", Spy)
    res = run_campaign(Scope(targets=["http://t.example"]), model=_stub_model(num_ctx=16384))
    assert captured["vault"] is res.vault and captured["has_graph"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_campaign.py::test_campaign_passes_vault_to_orchestrator_and_has_graph -v`
Expected: FAIL (vault not passed).

- [ ] **Step 3: Implement the wiring**

Pass `vault=vault` to `Orchestrator(...)`. Remove `EpisodicMemory` import and `episodic = EpisodicMemory()`; on `interrupted`, call `orchestrator.graph.clear()` in place of `episodic.clear()`. Keep `vault.purge()`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_campaign.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add lethe/campaign.py tests/test_campaign.py
git commit -m "feat(campaign): wire FactGraph as working memory, pass vault to orchestrator"
```

---

## Task 6: `KnowledgeBase` offline + seed

**Files:**
- Create: `lethe/memory/knowledge.py`
- Create: `kb/entries/kb001.json` … (seed web, ~8–12 entrées originales)
- Test: `tests/memory/test_knowledge.py`

**Interfaces:**
- Consumes: stdlib only ; `detect` (gateway/tokenizer) pour le test privacy.
- Produces:
  - `class KnowledgeBase(root: Path)` avec `default_root() -> Path` (→ `kb/` à la racine repo), `search(query: str, tag: str | None = None, limit: int = 5) -> list[dict]` (token-overlap, titre pondéré x2), `get(entry_id: str) -> dict`.
  - Entrées `{id,title,description,detail,commands,tags,source}`, **contenu générique original** (recon, CVE middleware, SQLi, déséria, LFI/RCE…).

- [ ] **Step 1: Write the failing tests**

```python
def test_search_finds_relevant_entry():
    kb = KnowledgeBase(KnowledgeBase.default_root())
    hits = kb.search("sql injection")
    assert hits and any("sql" in h["title"].lower() for h in hits)

def test_get_returns_entry():
    kb = KnowledgeBase(KnowledgeBase.default_root())
    assert kb.get("kb001")["id"] == "kb001"

def test_no_seed_entry_contains_detectable_value():  # Review Focus #2 / acceptance 6.4
    kb = KnowledgeBase(KnowledgeBase.default_root())
    for e in kb.list_entries():
        blob = json.dumps(e, ensure_ascii=False)
        assert detect(blob) == [], e["id"]
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/memory/test_knowledge.py -v`
Expected: FAIL (module + entries missing).

- [ ] **Step 3: Implement `KnowledgeBase` and seed entries**

Token-overlap search (stdlib `re` tokenizer, title counted twice), `get` by id, `list_entries` reading `root/entries/*.json`. Author 8–12 original generic entries. **Review the `detect()` privacy test against every seed entry before committing** — adjust any wording that trips it (use neutral examples like `example.test`, never a real host/IP).

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/memory/test_knowledge.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add lethe/memory/knowledge.py kb/entries tests/memory/test_knowledge.py
git commit -m "feat(memory): offline KnowledgeBase with original web seed, privacy-clean"
```

---

## Task 7: Outil MCP `kb_search` (court-circuit du guard)

**Files:**
- Modify: `lethe/mcp/tools.py` (champ `local` + enregistrement `kb_search`)
- Modify: `lethe/mcp/server.py` (routage local avant le pipeline, `kb` param)
- Test: `tests/mcp/test_kb_search_tool.py`

**Interfaces:**
- Consumes: `KnowledgeBase` (Task 6), `TOOLS`/`ToolDef` (tools.py).
- Produces:
  - `ToolDef(..., local: bool = False)` ; outil `kb_search` enregistré avec `local=True`, un arg `query` (role `DATA`, required).
  - `McpServer(..., kb: KnowledgeBase | None = None)` ; `run_tool` : si `tool_def.local`, router vers `self._kb.search(args["query"])` et retourner `{"output": <json>, "exit_code":0, "timed_out":False, "withheld":[], "error":None}` **avant** `check_exfiltration`/gateway/guard.

- [ ] **Step 1: Write the failing tests**

```python
def test_kb_search_local_bypasses_guard():  # Review Focus #3
    kb = KnowledgeBase(KnowledgeBase.default_root())
    srv = McpServer(vault=PrivacyVault("t"), scope=[], guard=_exploding_guard(), kb=kb)
    out = srv.run_tool("kb_search", {"query": "sql injection"})
    assert out["error"] is None and out["exit_code"] == 0  # guard never ran

def test_non_local_tool_still_hits_pipeline():  # Review Focus #3 (the "only it" half)
    srv = McpServer(vault=PrivacyVault("t"), scope=["in.scope"], guard=_exploding_guard())
    out = srv.run_tool("nmap", {"target": "UNKNOWN_PLACEHOLDER"})
    assert out["error"]  # exfiltration/guard rejected it

def test_kb_search_listed_in_tools():
    srv = McpServer(vault=PrivacyVault("t"), scope=[], kb=KnowledgeBase(KnowledgeBase.default_root()))
    assert any(t["name"] == "kb_search" for t in srv.list_tools())
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `pytest tests/mcp/test_kb_search_tool.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement the local-tool route**

Add `local: bool = False` to `ToolDef`; register `kb_search`. In `McpServer.__init__` accept `kb` and store it; at the top of `run_tool`, after resolving `tool_def`, `if tool_def.local: return self._run_local(tool_def, args)` where `_run_local` calls the KB and shapes the standard result dict (guard returns a clear error if `self._kb is None`).

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/mcp/test_kb_search_tool.py -v`
Expected: PASS.

- [ ] **Step 5: Wire `kb` into campaign + full suite**

In `campaign.py`, construct `KnowledgeBase(KnowledgeBase.default_root())` and pass `kb=` to `McpServer(...)`. Then:

Run: `pytest -q`
Expected: PASS (766 existing + new).

- [ ] **Step 6: Commit**

```bash
git add lethe/mcp/tools.py lethe/mcp/server.py lethe/campaign.py tests/mcp/test_kb_search_tool.py
git commit -m "feat(mcp): kb_search local tool bypassing the exec guard pipeline"
```

---

## Acceptance (design §6) → coverage

- §6.1 facts piégés rejetés → Task 2 (corpus adversarial + fuzz).
- §6.2 round-trip sans fuite → Task 2 + Task 3 (`render` sur facts placeholder).
- §6.3 corrélation par kind → Task 3.
- §6.4 KB sans valeur détectable → Task 6.
- §6.5 recherche KB via `kb_search` hors guard → Task 6 + Task 7.
- §6.6 mesure `num_ctx` → Task 1.
- §6.7 refus franc → Task 1.
- §6.8 anti-éviction → Task 4.
- §6.9 non-régression 766 → Task 7 step 5.
