# Fact graph typé + Knowledge Base offline — Document de conception

- **Date** : 2026-11-18
- **Statut** : conception, en attente de validation avant plan d'implémentation
- **Portée** : extension de Léthé v1 (web) — deux fonctionnalités P1 inspirées de sapper-v2 (fact graph typé, KB offline) + un invariant plateforme couplé (budget de contexte explicite `num_ctx`)
- **Dépend de** : `docs/design/2026-11-12-plateforme-pentest-autonome-souveraine-design.md` (invariant privacy)

> **Usage autorisé uniquement.** Même cadre que le design principal : tests d'intrusion autorisés.

---

## 1. Intention et pourquoi

Léthé v1 est complet (766 tests) : gateway privacy, MCP/toolbox, orchestration, mémoire deux étages. Mais la **mémoire de travail du modèle** reste pauvre : dans `orchestrator/loop.py`, le modèle ne reçoit que `tool_history[-10:]` tronqué à 4000 caractères, injecté brut. Aucune structure, aucune corrélation. `EpisodicMemory` est une liste plate `(phase, action, result_summary)` à côté, pas réellement exploitée par le raisonnement du modèle.

L'analyse de **sapper-v2** (framework multi-agent, 1er sur 634 équipes au Tencent Cloud Challenge, MIT) a identifié deux capacités éprouvées qui comblent exactement ce vide :

1. **Fact graph typé** — une mémoire de travail structurée où les observations confirmées sont des *facts* typés (`host`, `service`, `cred`, `vuln`, `loot`, `flag`) portant des `data` clé=valeur, ce qui rend les credentials réutilisables, les CVE corrélables, les findings comptables.
2. **Knowledge Base offline** — un savoir technique pré-chargé (techniques, mapping version→CVE, payloads) que l'agent consulte quand il identifie un fingerprint, au lieu de tout réinventer.

**Pourquoi maintenant** : augmenter la capacité de raisonnement de la plateforme **avant** les campagnes e2e Juice Shop, pour que le premier run réel exploite une mémoire corrélable plutôt qu'un historique brut.

**Clean-room** : on réimplémente les **concepts** de sapper (sa licence MIT le permettrait, mais on reste cohérent avec la discipline clean-room du projet). Aucune ligne copiée ; contenu KB entièrement original.

---

## 2. Objectifs, non-objectifs, anti-objectifs

### Objectifs
- Un **fact graph typé en forme placeholder** qui remplace `EpisodicMemory` comme mémoire de travail intra-campagne, et que le modèle peut corréler.
- Le modèle **émet des facts typés** via le canal JSON qu'il utilise déjà pour les findings (pas de nouveaux outils MCP pour le graphe).
- Une **KB offline** interrogeable par un **outil MCP `kb_search`**, zéro dépendance, 1 JSON par entrée.
- **Zéro régression** sur l'invariant privacy et sur les 766 tests existants.

### Non-objectifs
- Multi-agent (commander/soldiers/scouts) — hors v1.
- **Intents explicites** proposés par le modèle (Approche A « sapper intégral ») — ajoutable plus tard sans refonte.
- Model tiering, watchdog, escalation time-boxing — phases ultérieures.
- **Persistance** du fact graph entre campagnes — le graphe est **éphémère**, il meurt avec le vault comme `EpisodicMemory`. (Les leçons distillées restent le seul pont inter-campagne, inchangé.)

### Anti-objectifs (échec même si « ça marche »)
- **Toute fuite d'une valeur réelle** via un fact (`data`) ou une entrée KB.
- Un fact graph qui devient **le nouveau trou par lequel le clair fuit** — précisément le risque §1 du design principal transposé de la mémoire longue à la mémoire de travail.
- Une KB contenant **la moindre valeur client** : elle ne porte que du savoir générique, par construction.

---

## 3. Contraintes

- **Python 3.12+**, en-tête SPDX `# SPDX-License-Identifier: Apache-2.0` sur chaque fichier.
- **Clean-room** : aucune ligne de `sapper.py`/`kb.py` ; réimplémentation des concepts, contenu KB original.
- **Facts en forme placeholder uniquement** : un garde anti-fuite sur l'écriture (réutilisant `memory/verify.py` : `detect()` + regex placeholder + empreintes vault), au moins aussi strict que l'assertion déjà présente dans `EpisodicMemory`.
- **KB sans dépendance** : stdlib, recherche token-overlap (comme `recall`/`kb` de sapper).
- **Pas de régression** : les 766 tests passent toujours ; les nouveaux composants ont leur propre batterie.

---

## 4. Approches considérées

Axe principal : **qui écrit le fact graph, et comment le modèle le voit.**

- **A — Le modèle pilote le graphe (sapper intégral).** Nouveaux outils MCP `record_fact`/`add_intent`/`recall` ; le graphe remplace `tool_history` dans le prompt. Plein pouvoir de corrélation et d'intents explicites, mais gros changement de boucle, plus d'aller-retours outils, charge cognitive accrue.
- **B — Graphe auto-peuplé depuis les sorties d'outils.** L'orchestrateur extrait les facts via les détecteurs du tokenizer ; le modèle lit mais n'écrit pas. Le plus sûr côté privacy et le moins cher, mais extraction heuristique pauvre : **vide la feature de son intérêt** (pas de raisonnement structuré).
- **C — Hybride : le modèle émet des facts typés par le canal des findings. → CHOISIE.** On élargit le chemin `_parse_finding` : un fact est une généralisation d'un finding. Le modèle émet déjà du JSON ; on étend le schéma aux facts typés. `FactGraph` remplace `EpisodicMemory`, se construit depuis ce que le modèle émet, et s'injecte comme contexte structuré.

**Décision : C.** Elle livre le fait marquant — une mémoire de travail typée et corrélable que le modèle voit — **sans reconstruire la boucle**, et hérite directement du garde anti-fuite déjà testé sur `EpisodicMemory`. A reste la cible « sapper intégral » pour une v2 (les intents explicites s'ajoutent sans refonte) ; B est écartée car elle supprime le raisonnement structuré qui fait la valeur.

**KB — sous-décision : (a) outil MCP `kb_search`.** L'agent interroge quand il identifie un fingerprint ou se trouve bloqué (usage de sapper), plutôt qu'une auto-injection systématique. Un seul outil à déclarer, contrôle fin par le modèle.

---

## 5. Le « comment » décidé

### 5.1 Fact graph — `lethe/memory/factgraph.py`

- `@dataclass Fact` : `id: str`, `kind: str`, `data: dict[str, str]`, `description: str`, `source: str | None` (l'outil/itération qui l'a produit). `kind ∈ {host, service, cred, vuln, loot, flag, note}` (repris de sapper, réimplémenté).
- `class FactGraph` :
  - `add(fact_draft: dict, vault) -> Fact` : valide le kind, **passe la data et la description par le garde anti-fuite** (`verify`/`detect` + empreintes `vault.known_fingerprints()`), rejette toute valeur réelle, alloue un id, stocke.
  - `facts(kind: str | None = None) -> list[Fact]` : lecture, filtrable par kind (pour la corrélation : « tous les creds », « tous les services »).
  - `render() -> str` : rendu compact placeholder-form pour injection dans le prompt (inspiré de `_to_yaml_like` de sapper, réimplémenté).
  - `clear()` : purge (fin de campagne).
- **Intégration boucle** (`orchestrator/loop.py`) : `_parse_finding` devient un routeur d'émission — un JSON `{"title","evidence",...}` reste un finding ; un JSON `{"kind","data",...}` devient un fact ajouté au graphe. `_build_messages` injecte `graph.render()` **à la place** (ou en complément resserré) du `tool_history` brut.
- **Intégration campagne** (`campaign.py`) : `FactGraph` remplace `EpisodicMemory` comme mémoire de travail ; purgé avec le vault.

### 5.2 Knowledge Base — `lethe/memory/knowledge.py`

- `class KnowledgeBase` : `__init__(root)`, `search(query, tag=None, limit=5) -> list[dict]` (token-overlap, titre pondéré x2), `get(entry_id) -> dict`.
- Entrées sous `kb/entries/kbNNN.json` : `{id, title, description, detail, commands, tags, source}`. **Contenu original**, seed initial sur le sous-ensemble web (recon, CVE middleware, SQLi, déséria, LFI/RCE…).
- **Outil MCP `kb_search`** (`mcp/tools.py` + `mcp/server.py`) : **ne passe pas par le guard Docker** (lecture locale pure, pas d'exécution) ; retourne les entrées pertinentes au modèle. Déclaré dans `list_tools()` comme les autres.

### 5.3 Points d'intégration (calls du builder check, réglés)

- **Accès au vault pour le garde.** `FactGraph.add()` a besoin du vault (empreintes). Le vault est créé dans `campaign.py` et détenu par le serveur MCP. Décision : le **passer explicitement à l'`Orchestrator`** (nouveau paramètre), plutôt que de l'atteindre via `mcp` — dépendance claire, testable.
- **Rejet d'un fact.** Si `add()` rejette (valeur réelle détectée), on **dégrade** : le fact est abandonné et un `note` est enregistré au graphe (« fact rejeté : fuite potentielle »), jamais d'arrêt de campagne. Cohérent avec la doctrine « dégrade plutôt que bloquer » du design principal.
- **Court-circuit du guard pour `kb_search`.** Un attribut sur la déclaration d'outil (ex. `local: True`) fait que `run_tool()` route vers la KB **avant** le pipeline gateway/guard. Les autres outils sont inchangés.

### 5.4 Budget de contexte explicite — invariant plateforme

**Pourquoi ici.** Le prompt système d'un agent de pentest est volumineux (~25K tokens). Sur un modèle local, la plateforme ne doit jamais se reposer sur la fenêtre de contexte par défaut du moteur d'inférence (Ollama/llama.cpp défaut souvent 2–4K) : elle tronque *silencieusement* le prompt dès que la boucle agentique accumule des résultats d'outils, et le modèle perd alors ses propres consignes (appels malformés, abandon). **Le fact graph et la KB aggravent directement cette pression** : `FactGraph.render()` et les retours `kb_search` sont injectés dans la même fenêtre que le prompt système, les schémas d'outils et plusieurs tours de résultats. La fenêtre est une **ressource à budgétiser, pas un acquis** — on la traite comme un invariant de plateforme au même titre que l'invariant privacy.

**Ce que la plateforme doit faire :**

1. **Mesurer** la taille réelle du prompt système au démarrage de campagne (prompt + schémas d'outils), via `ModelClient.estimate_tokens` déjà présent.
2. **Fixer explicitement `num_ctx`** (paramètre passé au moteur par `ModelClient`) pour garantir une marge de travail : `prompt_système + schémas_outils + N tours de résultats + marge_graphe_KB`. Si le modèle/matériel ne peut pas accueillir ce minimum → **refus de démarrer avec un message clair** (modèle, `num_ctx` requis vs disponible), **jamais** de dégradation silencieuse. Doctrine distincte du « dégrade plutôt que bloquer » des facts : ici on bloque *au démarrage*, avant tout travail, pour ne pas lancer une campagne vouée à se corrompre.
3. **Protéger le noyau d'instructions de l'éviction** quand la fenêtre glisse : garder un noyau compact et replacer/réinjecter les **règles d'usage des outils** en fin de contexte à chaque tour (dans `_build_messages`), plutôt que de les laisser en tête où elles tombent les premières. Le budget `context_budget` existant (24000) et la troncation `tool_history[-10:]` / 4000 c. deviennent dérivés de `num_ctx` mesuré, non des constantes en dur.

**Couplage fact graph/KB.** La « marge_graphe_KB » du point 2 réserve explicitement de la place pour `render()` + les hits KB, et le point 3 garantit que l'injection du graphe ne pousse pas les règles d'outils hors fenêtre.

---

## 6. Critères d'acceptation (dont adversariaux)

Le fact graph écrit des données que le modèle voit → **composant de la frontière de confidentialité** → il lui faut des tests adversariaux anti-fuite, pas seulement un chemin nominal :

1. **Corpus de facts piégés** : facts avec IP littérale dans `data`, valeur réelle dans `description`, sous-chaîne correspondant à une empreinte vault connue → **tous rejetés** par `FactGraph.add()`. (Un placeholder résiduel, lui, est légitime dans la mémoire de travail — contrairement aux leçons longues.)
2. **Round-trip** : émission modèle (forme placeholder) → `add` → `render` → **aucune valeur réelle** dans le rendu injecté au modèle.
3. **Corrélation** : `facts("cred")` et `facts("service")` retournent les bons sous-ensembles ; un cred et un service portant le même `host=HOST_INTERNAL_001` sont reliables.
4. **KB privacy** : aucune entrée du seed ne contient de valeur détectable (`detect()` sur tout le lot).
5. **KB recherche** : `search("thinkphp rce")` remonte l'entrée pertinente ; `kb_search` via MCP retourne un résultat sans passer par le guard Docker.
6. **Budget de contexte — mesure** : au démarrage, la taille prompt système + schémas d'outils est mesurée ; `num_ctx` est fixé à une valeur ≥ ce minimum + marge, et effectivement transmis au moteur.
7. **Budget de contexte — refus franc** : si le minimum requis dépasse ce que le modèle/matériel peut offrir, la campagne **refuse de démarrer** avec un message nommant modèle, `num_ctx` requis et disponible — aucun run silencieusement dégradé.
8. **Anti-éviction** : un test où la fenêtre glisse (historique long) vérifie que les règles d'usage des outils restent présentes en fin de contexte à chaque tour.
9. **Non-régression** : les 766 tests existants passent.

---

## 7. Laissé au builder

- Schéma exact des clés `data` par kind (ex. `service` → host/port/proto/product/version).
- Taille et sujets du seed KB initial.
- Format précis du rendu `FactGraph.render()` dans le prompt.
- Garder `EpisodicMemory` en coulisse (compat) ou le supprimer nettement.
- Faut-il resserrer le `tool_history` brut une fois le graphe injecté, ou le retirer entièrement.

---

*À valider sur le fond avant le plan d'implémentation détaillé (découpage en tâches testables).*
