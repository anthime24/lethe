# Léthé — Condensation des sorties d'outils (reporting) — Plan d'implémentation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Le modèle voit le *signal* de chaque sortie d'outil (lignes de résultat) au lieu des 4000 premiers caractères saturés de bannière, pour qu'il puisse enfin émettre findings/facts.

**Architecture:** Un module `lethe/model/toolsignal.py` expose `condense_tool_output(tool_name, raw, char_budget)` : registre d'extracteurs par outil (filtrage ligne-à-ligne, conservateur) + fallback générique. Unique point de câblage à `loop.py:227`, **au rendu** — le raw complet reste intact dans `tool_history` et les événements.

**Tech Stack:** Python 3, stdlib `re` uniquement (aucune nouvelle dépendance). Réutilise `truncate_output` de `lethe/model/context.py`.

**Spec:** `docs/design/2026-12-01-lethe-reporting-condensation-design.md`

## Global Constraints

- Condensation **au rendu** (`_build_messages`) uniquement ; `_execute_tool` et `tool_history` restent inchangés.
- `LOOP_OUTPUT_CHARS` reste la source unique du budget (`lethe/model/context.py`) — ne jamais dupliquer la valeur en littéral.
- **Filtrage ligne-à-ligne, jamais de réécriture d'une ligne** : une ligne est soit gardée verbatim, soit retirée entière. Garantit la survie des jetons opaques (URL_001, IP_PRIVATE_001…).
- **Invariant conservateur :** retirer une ligne *seulement* si elle matche un motif de bruit connu ; toute ligne non reconnue est gardée.
- En-tête SPDX de tout nouveau fichier = **celui des fichiers voisins déjà commités** (`# SPDX-License-Identifier: Apache-2.0`). Ne PAS adopter de relicensing AGPL en cours (travail non commité, séparé) dans ces commits.
- Aucune nouvelle dépendance.

## Review Focus

- **Outil sans extracteur enregistré** → doit tomber sur le fallback générique, jamais planter, jamais renvoyer vide. (test en Task 2)
- **Sortie vide ou quasi-vide** (outil crashé, exit≠0) → renvoyée telle quelle, sans marqueur de coupure, sans planter. (test en Task 2)
- **Sortie déjà sous le budget** → renvoyée inchangée, aucun marqueur de coupure parasite. (test en Task 2)
- **Ligne de résultat porteuse d'un jeton opaque** que l'extracteur pourrait confondre avec du bruit → gardée (invariant conservateur). (test en Task 3)
- **Sortie dé-bruitée encore au-dessus du budget** → on garde la **queue** (résultats en fin), la ligne de résultat survit, budget respecté. (test en Task 2 pour le fallback, Task 3 par outil)

---

### Task 1: Capturer les fixtures réelles (vérification intégrée)

Remplace le spike : prouver qu'un résultat existe bien **au-delà du caractère 4000** dans une vraie sortie, et figer ces sorties comme fixtures (ne pas deviner les bannières).

**Files:**
- Create: `tests/fixtures/toolsignal/nuclei_juiceshop.txt` (stdout verbatim)
- Create: `tests/fixtures/toolsignal/sqlmap_juiceshop.txt` (stdout verbatim)
- Create: `tests/fixtures/toolsignal/feroxbuster_juiceshop.txt` (stdout verbatim)
- Create: `tests/fixtures/toolsignal/README.md` (provenance : commande, cible, date)

**Interfaces:**
- Produces: les 3 fichiers fixture, consommés par les tests de Task 2 (fallback) et Task 3 (extracteurs).

- [ ] **Step 1:** Vérifier Juice Shop up (`curl -s -o /dev/null -w '%{http_code}' http://localhost:3000` → `200` ; sinon `docker start juice-shop` + attendre).
- [ ] **Step 2:** Lancer `nuclei`, `sqlmap` et `feroxbuster` contre `http://localhost:3000` via le toolbox MCP (mêmes invocations que les runs #12), capturer **stdout verbatim** dans les 3 fichiers.
- [ ] **Step 3:** Confirmer pour nuclei ET sqlmap qu'au moins une ligne de résultat (hit de sévérité ; `Parameter:`/`is vulnerable`) existe à un offset **> 4000** dans le fichier. Le noter dans le README avec l'offset.
- [ ] **Step 4:** Si un outil ne produit **aucun** résultat : le consigner dans le README comme problème distinct (invocation/params) à remonter — ne pas bloquer le reste.
- [ ] **Step 5:** Commit (`git add tests/fixtures/toolsignal/ && git commit -m "test(toolsignal): fixtures réelles nuclei/sqlmap/feroxbuster"`).

---

### Task 2: Cœur `condense_tool_output` + fallback générique

**Files:**
- Create: `lethe/model/toolsignal.py`
- Test: `tests/model/test_toolsignal.py`

**Interfaces:**
- Consumes: `truncate_output` de `lethe/model/context.py`.
- Produces :
  - `condense_tool_output(tool_name: str, raw: str, char_budget: int) -> str` — normalise `tool_name`, route vers l'extracteur du registre ou le fallback, applique le budget.
  - `_EXTRACTORS: dict[str, Callable[[str], str]]` — registre nom→extracteur (vide à cette étape, rempli en Task 3).
  - `_generic_denoise(raw: str) -> str` — retire les lignes de bruit générique (séquences ANSI, barres de progression, rafales de lignes vides) ; garde toute autre ligne.
  - `_fit_budget(text: str, char_budget: int) -> str` — si `len(text) <= char_budget`, renvoie `text` inchangé ; sinon garde les `char_budget` derniers caractères préfixés d'un marqueur `[... N caractères coupés ...]`.

- [ ] **Step 1: Écrire les tests qui échouent** dans `tests/model/test_toolsignal.py` :

```python
def test_under_budget_returned_unchanged():
    assert condense_tool_output("inconnu", "ligne a\nligne b", 4000) == "ligne a\nligne b"

def test_empty_output_returns_empty_no_marker():
    out = condense_tool_output("nuclei", "", 4000)
    assert out == ""
    assert "coupé" not in out

def test_unknown_tool_uses_generic_never_crashes_never_empty():
    raw = "résultat important\n" * 500  # > 4000 chars, aucun bruit
    out = condense_tool_output("outil-jamais-vu", raw, 4000)
    assert out                       # non vide
    assert "résultat important" in out

def test_generic_denoise_drops_progress_keeps_results():
    raw = "\x1b[32mprogress 50%\x1b[0m\nSCOPE_URL_001 trouvé\n"
    out = _generic_denoise(raw)
    assert "SCOPE_URL_001 trouvé" in out
    assert "progress" not in out

def test_fit_budget_keeps_tail_and_marks_cut():
    text = "DEBUT " + "x" * 5000 + " RESULTAT_FINAL"
    out = _fit_budget(text, 4000)
    assert "RESULTAT_FINAL" in out   # la queue survit
    assert len(out) <= 4000 + 40     # budget + marqueur
    assert "coupé" in out

def test_opaque_token_on_kept_line_survives():
    raw = "Parameter: id (GET) — IP_PRIVATE_001\n"
    assert "IP_PRIVATE_001" in condense_tool_output("inconnu", raw, 4000)
```

- [ ] **Step 2: Lancer les tests, vérifier l'échec** — `pytest tests/model/test_toolsignal.py -v` → FAIL (module absent).
- [ ] **Step 3: Implémenter** `toolsignal.py` : `_fit_budget` (tail + marqueur, budget via `char_budget`), `_generic_denoise` (regex ANSI `\x1b\[[0-9;]*m`, lignes de progression `%`/`\r`, rafales de vides — **retrait seulement sur match connu**), `_EXTRACTORS = {}`, `condense_tool_output` (normalise `tool_name.strip().lower()`, choisit extracteur ou `_generic_denoise`, puis `_fit_budget`). En-tête SPDX.
- [ ] **Step 4: Lancer les tests, vérifier le succès** — `pytest tests/model/test_toolsignal.py -v` → PASS.
- [ ] **Step 5: Commit** (`feat(toolsignal): cœur condense_tool_output + fallback générique`).

---

### Task 3: Extracteurs par outil (nuclei, sqlmap, feroxbuster, ffuf, katana)

Travail de même forme ×5. Chaque extracteur garde les lignes de résultat, retire le bruit **dérivé des fixtures réelles** (Task 1), jamais ne réécrit une ligne.

**Files:**
- Modify: `lethe/model/toolsignal.py` (ajoute les extracteurs + les enregistre dans `_EXTRACTORS`)
- Test: `tests/model/test_toolsignal.py` (ajoute une classe de tests par outil)

**Interfaces:**
- Consumes: `_generic_denoise`, `_fit_budget` (Task 2) ; les fixtures (Task 1).
- Produces: `_EXTRACTORS` peuplé pour `nuclei`, `sqlmap`, `feroxbuster`, `ffuf`, `katana`.

- [ ] **Step 1: Écrire les tests qui échouent** — d'abord un helper `_read_fixture(name: str) -> str` dans le fichier de test (lit `tests/fixtures/toolsignal/<name>` relatif au fichier) ; puis, pour nuclei et sqlmap, des tests **dérivés de la fixture** (robustes au texte exact de la bannière) :

```python
def test_nuclei_drops_banner_keeps_severity_hits():
    raw = _read_fixture("nuclei_juiceshop.txt")
    out = condense_tool_output("nuclei", raw, 4000)
    assert raw.splitlines()[0] not in out           # 1re ligne = bannière, retirée
    for line in raw.splitlines():
        if re.match(r"\[(critical|high|medium|low)\]", line):
            assert line in out                       # chaque hit de sévérité gardé
    assert len(out) <= 4000 + 40

def test_sqlmap_drops_disclaimer_keeps_parameter_block():
    raw = _read_fixture("sqlmap_juiceshop.txt")
    out = condense_tool_output("sqlmap", raw, 4000)
    assert "legal disclaimer" not in out.lower()
    for marker in ("Parameter:", "Type:", "Payload:"):
        if marker in raw:
            assert marker in out

def test_extractor_keeps_unrecognized_line():          # invariant conservateur
    out = condense_tool_output("nuclei", "LIGNE_INATTENDUE_XYZ\n", 4000)
    assert "LIGNE_INATTENDUE_XYZ" in out

def test_opaque_token_in_result_line_survives_per_tool():
    raw = "[high] xss sur URL_001/#/search?q=\n"
    assert "URL_001" in condense_tool_output("nuclei", raw, 4000)
```

(ffuf, katana, feroxbuster : un test analogue « bannière/bruit retiré, ligne de résultat gardée, ligne inconnue gardée », sur fixture quand elle existe sinon échantillon synthétique.)

- [ ] **Step 2: Lancer, vérifier l'échec** — `pytest tests/model/test_toolsignal.py -v` → FAIL (extracteurs absents).
- [ ] **Step 3: Implémenter les 5 extracteurs** : chacun part de `_generic_denoise` puis retire ses lignes de bruit propres (motifs **tirés des fixtures**, ex. nuclei : bloc bannière projectdiscovery + `[INF]` ; sqlmap : art ASCII `___`, `[*] starting`, disclaimer légal, `[INFO]`/`[WARNING]`) et **garde toute ligne non reconnue**. Enregistrer dans `_EXTRACTORS`.
- [ ] **Step 4: Lancer, vérifier le succès** — `pytest tests/model/test_toolsignal.py -v` → PASS.
- [ ] **Step 5: Commit** (`feat(toolsignal): extracteurs nuclei/sqlmap/feroxbuster/ffuf/katana`).

---

### Task 4: Câbler dans la boucle (`loop.py:227`)

**Files:**
- Modify: `lethe/orchestrator/loop.py` (`_build_messages`, ligne ~227)
- Test: `tests/orchestrator/test_loop.py` (ajoute un test)

**Interfaces:**
- Consumes: `condense_tool_output` (Task 2).

- [ ] **Step 1: Écrire le test qui échoue** — assertion sur l'**effet downstream** (le message rendu que le modèle reçoit), pas sur un état intermédiaire :

```python
def test_build_messages_renders_condensed_tool_output():
    # tool_history avec une sortie nuclei bannière-en-tête + résultat au-delà de 4000 chars
    loop.state.tool_history = [{"call": {"name": "nuclei"},
                               "output": BANNER + "x"*4500 + "\n[high] RESULT_HIT\n"}]
    msgs = loop._build_messages(role)
    rendered = "\n".join(m["content"] for m in msgs if m["role"] == "user")
    assert "RESULT_HIT" in rendered          # le résultat atteint le modèle
    assert BANNER.splitlines()[0] not in rendered   # la bannière a été retirée
```

- [ ] **Step 2: Lancer, vérifier l'échec** — `pytest tests/orchestrator/test_loop.py -k condensed -v` → FAIL.
- [ ] **Step 3: Modifier `loop.py:227`** — remplacer `entry.get("output", "")[:LOOP_OUTPUT_CHARS]` par `condense_tool_output(entry.get("call", {}).get("name", ""), entry.get("output", ""), LOOP_OUTPUT_CHARS)`. Ajouter l'import.
- [ ] **Step 4: Lancer la suite** — `pytest tests/orchestrator/test_loop.py -v` puis `pytest -q` → PASS (vérifier qu'aucun test de budget/préflight ne régresse ; le budget cible reste `LOOP_OUTPUT_CHARS`).
- [ ] **Step 5: Commit** (`feat(orchestrator): rend la sortie d'outil condensée au lieu de la tronquer brut`).
