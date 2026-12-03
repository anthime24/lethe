# Léthé — Condensation des sorties d'outils (reporting)

Design court · 2026-12-01 · branche cible : à créer depuis `feat/forcage-discipline` @ 0d1a8cb (main est un scaffold vide sans code ; le code réel et la boucle vivent sur cette branche)

## Intent & pourquoi

`qwen3.5:35b-a3b` est le premier modèle *agentique* du benchmark : sur 3 runs
consécutifs (#12/#12b/#12c) il enchaîne reco → découverte de contenu →
exploitation. Mais il émet **0 finding** et **0 fact**. Ce n'est pas un défaut
de capacité : c'est qu'**il ne voit pas les résultats des outils**.

Diagnostic (confirmé dans le code) : la boucle rend au modèle les **4000
premiers caractères** de chaque sortie d'outil —
`loop.py:227`, `entry.get("output","")[:LOOP_OUTPUT_CHARS]`. Pour `nuclei` et
`sqlmap`, ces 4000 premiers caractères sont saturés par la bannière ASCII, la
version, le disclaimer légal et les barres de progression ; les vraies lignes
de résultat (« parameter X is injectable », hits de sévérité) arrivent **après**
et sont coupées. Le modèle ne peut rapporter que ce qu'il voit.

Le raw complet est conservé en état (`tool_history[i]["output"]`) ; seule la
copie *rendue* est tronquée. On peut donc condenser au rendu sans rien perdre.

## Goals

- Le modèle voit le **signal** (lignes de résultat) de chaque sortie d'outil,
  dans le même budget de caractères.
- **Déterministe**, zéro appel modèle supplémentaire (pas de latence ajoutée).
- Le raw complet reste intact en état et dans les événements.

## Non-goals

- Changer le budget token global : `LOOP_OUTPUT_CHARS` reste la taille cible.
- Toucher aux garde-fous de discipline (G1/G2/G3) ou au parsing finding/fact.
- Brancher le résumé par modèle (approche B, cf. ci-dessous).

## Anti-goals (un échec même si ça « marche »)

- Un extracteur qui jette une vraie ligne de résultat.
- Perdre une IP, une URL ou un jeton opaque (placeholder) au filtrage.
- Casser la fidélité des logs : les événements continuent de porter le raw.

## Contraintes

- **Privacy** : on ne fait que *filtrer des lignes entières*, jamais réécrire
  le contenu d'une ligne — les placeholders opaques survivent par construction.
- Condensation **au rendu** (`_build_messages`), pas au stockage : `_execute_tool`
  et `tool_history` restent inchangés.
- Budget caractères = `LOOP_OUTPUT_CHARS` (source unique, `context.py`).

## Approches

Les trois ont été posées ; l'humain a choisi **A**, sans spike (la vérification
est repliée dans la tâche 1, voir plus bas).

- **A — extraction heuristique par outil (choisie).** Un extracteur par outil
  bruyant (`feroxbuster`, `ffuf`, `katana`, `nuclei`, `sqlmap`) jette le bruit
  connu (bannière, progression, lignes version/INFO/disclaimer) et garde les
  lignes de résultat ; fallback générique pour tout autre outil. Déterministe,
  0 coût modèle. *Coût :* des motifs par outil à maintenir ; un nouvel outil
  retombe sur le fallback (correct mais grossier).
- **B — résumé par le modèle** (`summarize_tool_output`, déjà écrit, non branché).
  *Rejetée :* +1 appel modèle par grosse sortie (latence) et aucune garantie
  que le signal survive au résumé d'un modèle faible.
- **C — troncature tête+queue** (`truncate_output`, déjà écrit, non branché).
  *Rejetée seule* (trop grossière : garde du bruit en tête), mais **réutilisée
  comme fallback** à l'intérieur de A.

## Le comment (décidé)

- Nouveau module `lethe/model/toolsignal.py` exposant
  `condense_tool_output(tool_name: str, raw: str, char_budget: int) -> str`.
- Un **registre** `{nom_outil_normalisé: extracteur}`. Extracteur manquant →
  **fallback générique** : retirer les lignes de bruit évidentes (ANSI, barres
  de progression, lignes vides en rafale) puis `truncate_output` (tête+queue).
- Chaque extracteur garde les lignes de résultat, borne au budget en **gardant
  la queue** si dépassement (les résultats sont en fin de sortie), et marque la
  coupure.
- **Wiring** (unique) : `loop.py:227` remplace
  `entry.get("output","")[:LOOP_OUTPUT_CHARS]` par
  `condense_tool_output(name, raw, LOOP_OUTPUT_CHARS)`, où `name` vient de
  `entry["call"]`. Le reste de `_build_messages` est inchangé.

## Vérification intégrée (remplace le spike)

Première tâche du plan, **avant d'écrire les extracteurs** : capturer une
sortie **réelle et complète** de `nuclei` et de `sqlmap` contre Juice Shop,
confirmer qu'un résultat existe bien au-delà du caractère 4000, et figer ces
captures comme **fixtures de test**. Si un outil ne produit réellement aucun
résultat, c'est un problème distinct (invocation/params) à remonter — la
condensation reste utile (le modèle verra « rien trouvé » au lieu d'une
bannière), mais on l'aura su avant de bâtir dessus.

## Laissé au builder

- La liste exacte des motifs de bruit par outil, **dérivée des fixtures réelles**
  (ne pas deviner les bannières).
- Le format du marqueur de coupure.
- Les tests par extracteur : bruit jeté, signal gardé, **jeton opaque préservé**,
  budget respecté, fallback sur outil inconnu.
