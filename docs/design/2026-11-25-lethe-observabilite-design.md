# Observabilité de campagne (flux live + journal JSONL) — Document de conception

- **Date** : 2026-11-25
- **Statut** : conception, en attente de validation avant plan d'implémentation
- **Portée** : rendre une campagne `lethe run` observable en direct et après coup
- **Dépend de** : `docs/design/2026-11-12-plateforme-pentest-autonome-souveraine-design.md` (invariant privacy : aucune vraie valeur dans les logs)

> **Usage autorisé uniquement.** Même cadre que le design principal.

---

## 1. Intention et pourquoi

Aujourd'hui une campagne est une **boîte noire** : `campaign.py` imprime une bannière puis, à la fin, « Findings : N ». Pendant que la boucle `run_phase` enchaîne modèle↔outils, **rien** ne sort. Lors du premier run réel (Juice Shop, modèle Qwen3.5 9B sur la tour), il a fallu écrire un script d'instrumentation ad hoc pour constater que les 5 outils de recon s'exécutaient bel et bien — un utilisateur normal n'a aucune visibilité, et un échec silencieux (ex. le modèle hallucinait la cible) est indétectable sans lire le code.

**But** : qu'un utilisateur **voie ce que la plateforme fait**, en direct et sans script, et qu'il reste une **trace durable** pour déboguer, analyser ou rejouer une campagne. C'est le premier levier de l'objectif « accessible et simple d'utilisation ».

---

## 2. Objectifs, non-objectifs, anti-objectifs

### Objectifs
- Un **flux live lisible** (une ligne compacte par étape) pendant `lethe run` : début de phase, appel d'outil + résultat, finding, fact, fin de phase, refus/erreur.
- Un **journal structuré JSONL** (1 événement par ligne) écrit **en direct** à côté du rapport, pour analyse/replay/support.
- Les deux alimentés par **un seul flux d'événements** émis par l'orchestrateur, sans que celui-ci connaisse le formatage.
- **Zéro régression** sur les 868 tests ni sur l'invariant privacy.

### Non-objectifs
- Pas de TUI/curses, pas de barre de progression animée, pas de streaming distant.
- Pas d'export métriques/télémétrie (Prometheus, OTel…).
- Le JSONL **ne remplace pas** le rapport final et **n'est pas réhydraté**.
- Pas de rejeu automatique d'une campagne depuis le JSONL (le format doit le *permettre*, pas l'implémenter).

### Anti-objectifs (échec même si « ça marche »)
- **Un événement qui transporte une vraie valeur** (IP/hôte/URL/cred en clair) : l'observabilité deviendrait un nouveau trou de fuite — exactement le risque transposé du fact graph aux logs. Le JSONL et le flux live ne portent **que des placeholders**.

---

## 3. Contraintes

- **Python 3.12+**, en-tête SPDX sur chaque nouveau fichier, stdlib uniquement (json, dataclasses, datetime).
- **Forme placeholder uniquement** dans tout événement : les snippets de sortie d'outil proviennent de `gateway.sanitize_output` (déjà tokenisés), les findings/facts sont en placeholders (le rapport final est le **seul** artefact réhydraté). Un test anti-fuite (`detect()` sur le JSONL complet d'un run) le vérifie.
- **Écriture live** : le JSONL est flushé à chaque ligne (durable même si la campagne crashe).
- **Découplage** : l'orchestrateur émet, il ne formate pas ; le formatage vit dans les sinks.
- **Opt-in côté bibliothèque** : un appelant de `run_campaign` sans observateur ne paie rien (observateur nul par défaut) ; la CLI, elle, branche les sinks.
- **Pas de régression** : 868 tests toujours verts ; nouveaux composants avec leur propre batterie.

---

## 4. Approches considérées

Axe : **comment l'orchestrateur émet les événements, et comment les deux sorties les consomment.**

- **A — Interface observateur (callback). → CHOISIE.** `Orchestrator` reçoit un `observer` optionnel ; la boucle émet un `Event` structuré à chaque étape ; la CLI branche deux consommateurs (afficheur stdout + écrivain JSONL) sur ce même flux via un fan-out. L'orchestrateur ignore le formatage.
- **B — Module `logging` standard.** `logger.info(...)` dans la boucle ; handlers console + fichier. Écarté : `logging` est orienté chaînes → JSONL structuré bricolé, mélange humain/machine pénible, tests d'événements exacts difficiles, discipline placeholder plus lâche.
- **C — Trace renvoyée + prints inline.** `run_phase` accumule et imprime, JSONL écrit à la fin. Écarté : couple émission/formatage, JSONL **perdu si crash**, peu extensible.

**Décision : A.** Seule option qui sert proprement **les deux** sorties depuis un flux unique, garde la boucle découplée et testable, écrit le journal en direct, et offre **un seul point** où garantir la forme placeholder.

---

## 5. Le « comment » décidé

### 5.1 Modèle d'événement — `lethe/observability/events.py` (nouveau module)
- `@dataclass(frozen=True) Event` : `ts: str` (ISO 8601 UTC), `phase: str`, `iteration: int`, `kind: str`, `data: dict[str, ...]` (charge utile propre au kind, **placeholders only**).
- `EVENT_KINDS` (ensemble figé) : `phase_start`, `tool_call`, `tool_result`, `finding`, `fact`, `phase_end`, `campaign_end`, `refused`, `error`.
- Charges utiles (indicatives, le builder fige les clés exactes) :
  - `tool_call` : `{tool, args}` (args en placeholders)
  - `tool_result` : `{tool, exit_code, timed_out, withheld, output_snippet}` (snippet tronqué ~200 c., déjà sanitizé)
  - `finding` : `{title, status, severity}` (placeholders)
  - `fact` : `{kind, id}`
  - `phase_end` : `{phase, findings, facts, reason}` où `reason ∈ {phase_complete, stop, max_iterations, unparsed_content}` ; quand `unparsed_content` (le modèle a répondu du texte ni finding/fact/tool → fall-through break), inclure `snippet` (tronqué, placeholder-form). **C'est précisément ce qui manquait pour diagnostiquer le « 0 finding » du premier run.**
  - `campaign_end` : `{findings, duration_s}` ; `refused`/`error` : `{message}`
- `Event.as_dict() -> dict` pour le JSONL.

### 5.2 Interface + sinks — `lethe/observability/observer.py`
- `class Observer(Protocol)` : `emit(self, event: Event) -> None`.
- `NullObserver` : no-op (défaut).
- `JsonlObserver(path)` : écrit `json.dumps(event.as_dict()) + "\n"` et **flush** à chaque emit ; ferme proprement (`close()`).
- `ConsoleObserver(stream=sys.stdout, verbose=False)` : formate chaque kind en **une ligne compacte** (ex. `[recon · 3/25] → whatweb(URL_001)  ✓ 200 OK` ; `✦ finding: XSS (unconfirmed)` ; `— phase web terminée : 2 findings, 5 facts`). `verbose` ajoute le snippet de sortie. Il tient des **compteurs** au fil des événements (appels d'outils, findings par statut/sévérité, facts, phases + leur `reason`) et, sur `campaign_end`, imprime un **résumé de fin de campagne** compact (voir §5.6).

### 5.6 Résumé de fin de campagne
Sur `campaign_end`, `ConsoleObserver` imprime un bloc récap lisible, dérivé des compteurs accumulés — p.ex. :
```
═ Campagne terminée (durée 92s) ═
Outils exécutés : 5 (whatweb, wafw00f, naabu, httpx, katana)
Findings : 2  (1 confirmed, 1 unconfirmed)  ·  Facts : 5
Phases : web → max_iterations
Journal : rapport.events.jsonl  ·  Rapport : rapport.md
```
Affiché même avec `--quiet`? Non : `--quiet` supprime tout le flux console, résumé compris (les scripts lisent le JSONL). Le résumé vit dans le sink console, pas dans `campaign.py` (qui garde juste son message actuel « Rapport écrit dans … »).
- `FanoutObserver(observers: list[Observer])` : relaie `emit` à chacun ; `close()` propagé.

### 5.3 Émission dans la boucle — `orchestrator/loop.py`
- `Orchestrator(..., observer: Observer | None = None)` → `self._observer = observer or NullObserver()`.
- Helper privé `self._emit(kind, **data)` : construit l'`Event` (horodatage, `self.state.current_phase`, `self.state.iteration`) et appelle `self._observer.emit(...)`.
- Points d'émission dans `run_phase` : `phase_start` au début ; `tool_call` avant `run_tool`, `tool_result` après ; `finding` quand un finding est ajouté ; `fact` quand un fact est ajouté au graphe ; `phase_end` à la sortie. `run_campaign` émet `campaign_end`.

### 5.4 Niveau campagne + câblage CLI — `campaign.py`, `cli.py`
- `run_campaign(..., observer: Observer | None = None)` : passe l'observateur à l'`Orchestrator` ; émet `refused` sur `ContextBudgetError` (avant de purger+propager) et `campaign_end` en fin normale.
- `cli.py` construit l'observateur selon les flags et le passe à `run_campaign` :
  - **flux live actif par défaut** (`ConsoleObserver` sur stdout) ; `--quiet` le supprime ; `-v/--verbose` ajoute les snippets.
  - **JSONL toujours écrit** à `--events <path>` ; défaut dérivé de `--report` (`rapport.md` → `rapport.events.jsonl`).
  - fan-out des deux ; `close()` dans le `finally`.

### 5.5 Points réglés (mes appels)
- Événements et JSONL **en placeholders, jamais réhydratés** (seul le rapport final l'est).
- Flux live **par défaut on** (objectif « simple ») ; `--quiet` pour les scripts.
- JSONL **à côté du rapport** par défaut, surchargéable par `--events`.
- Snippet d'outil **tronqué** (~200 c.) dans les événements ; sortie complète jamais dans le flux.
- Appelant bibliothèque sans observateur → `NullObserver` (coût nul).

---

## 6. Critères d'acceptation (dont anti-fuite)

1. **Séquence d'événements** : pour un modèle+MCP scriptés, un `RecordingObserver` capture l'ordre attendu (`phase_start` → `tool_call`/`tool_result` → `finding`/`fact` … → `phase_end` → `campaign_end`).
2. **JSONL valide et live** : chaque ligne est un JSON parsable ; le fichier contient les événements même si la campagne lève après quelques itérations (flush par ligne).
3. **Flux live lisible** : `ConsoleObserver` produit une ligne compacte par kind ; `--quiet` n'émet rien sur stdout ; `-v` ajoute le snippet.
4. **Anti-fuite** : sur une campagne (sorties d'outils simulées contenant des placeholders), `detect()` sur **tout** le JSONL et sur les lignes console ne trouve **aucune** vraie valeur.
5. **Opt-in** : `run_campaign` sans observateur n'écrit rien et n'imprime rien de plus qu'aujourd'hui.
6. **Raison de fin de phase** : `phase_end.reason` reflète la vraie cause (`phase_complete`/`stop`/`max_iterations`/`unparsed_content`) ; le cas `unparsed_content` porte un `snippet` placeholder-form — le run Juice Shop (modèle qui répond du texte) doit être diagnostiquable depuis le seul JSONL.
7. **Résumé de fin de campagne** : sur `campaign_end`, le `ConsoleObserver` imprime un récap compact (durée, outils exécutés, findings par statut, facts, phases + `reason`, chemins JSONL/rapport) dérivé de ses compteurs ; supprimé par `--quiet`.
8. **Non-régression** : les 868 tests passent ; `campaign_end`/`refused` émis aux bons endroits (dont sur `ContextBudgetError`).

---

## 7. Laissé au builder
- Clés exactes de chaque charge utile et format précis des lignes console (emojis/ascii, i18n FR/EN).
- Flux de sortie du live (stdout vs stderr) et interaction avec le message « Rapport écrit dans … ».
- Rotation/taille max du JSONL (probablement hors scope v1).

---

*À valider sur le fond avant le plan d'implémentation détaillé.*
