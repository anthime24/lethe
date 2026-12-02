<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Design — Multi-phases (recon → exploit) + parseur tolérant

Date : 2026-12-02 · Branche : `feat/reporting-as-tool` · Taille : petit (2 changements ciblés)

## Intention & pourquoi
Le benchmark montre que `qwen3.5` *sait* exploiter (sqlmap×5 sur DVWA) mais que, sur Léthé,
l'exploitation est aléatoire et les findings restent à 0. Cause structurelle trouvée : la campagne
n'exécute **qu'une seule phase** (`run_campaign` : `for phase in (DEFAULT_ROLE,)`), alors que la
méthodologie en décrit quatre. Il n'existe aucune **phase d'exploitation** distincte qui force le
pivot vers sqlmap/nuclei. En parallèle, l'issue `unparsed_content` laisse des modèles valables
(qwen3-coder, OK dans DarkMoon) **s'échapper** de la boucle en 7 s dès que leur format d'appel
dévie un peu.

## Objectifs
1. La campagne enchaîne une phase **recon** puis une phase **exploit**, l'exploit voyant (via le
   graphe de faits persistant, déjà rendu au prompt) ce que la recon a découvert.
2. La phase exploit est **gardée** : impossible de la clore tant qu'aucun outil d'exploitation n'a
   tourné (G2 généralisé par phase).
3. Un `content` non parsable ne **termine plus** une phase ; il déclenche une correction et la boucle
   continue (bornée par `max_iter`). Extraction JSON **tolérante** pour les appels d'outils et les facts.

## Non-objectifs / anti-objectifs
- Pas de méthodologies réseau/API pour l'instant (recon+exploit web uniquement).
- Pas de phases pilotées par le scope/CLI (sur-ingénierie).
- On ne cherche PAS à garantir un finding (ça dépend du modèle/cible) ; on retire les blocages structurels.
- Anti-objectif : qu'une phase exploit vide (0 outil d'exploitation) puisse se déclarer « terminée ».

## Contraintes
- La boucle est déjà écrite pour itérer des phases (`run_phase(role_name)` existe) ; réutiliser.
- Invariant de confidentialité intact (placeholders, redaction) ; aucun nouveau canal de données réelles.
- TDD, en-têtes de licence par répertoire (orchestrator = AGPL), suite verte.

## Approches (retenues vs écartées)
**Pièce 1 — multi-phases**
- ✅ *Deux rôles* : `web.md` (phase `recon`, inchangé jusqu'à la découverte de contenu) + nouveau
  `exploit.md` (phase `exploit`). `run_campaign` enchaîne `("web", "exploit")`. Transition sur
  `PHASE_COMPLETE` de la recon (déjà gardée par G2).
- ❌ *Machine à sous-phases dans un seul rôle* : plus complexe, mélange prompt recon/exploit.
- ❌ *Phases déclarées dans le scope* : sur-ingénierie à ce stade.

**Pièce 2 — parseur tolérant**
- ✅ *Extraction JSON tolérante + unparsed ne clôt plus* : récupère le premier objet `{…}` équilibré ;
  un contenu non parsé injecte une correction et continue.
- ❌ *Tolérance d'extraction seule* (sans toucher la clôture) : laisse l'échappatoire ouverte.

## Décisions prises (validées avec l'utilisateur)
- **`--max-iter` devient « par phase »** : le compteur d'itérations est remis à zéro au début de
  chaque phase ; chaque phase dispose de son propre budget.
- **`unparsed_content` ne termine plus une phase** : seuls `STOP`/`PHASE_COMPLETE` (sous réserve du
  gating) ou l'épuisement de `max_iter` terminent une phase.
- **Gate par phase** : `PHASE_GATE_TOOLS = {"recon": {feroxbuster, ffuf, katana}, "exploit":
  {sqlmap, nuclei, ...}}` ; le flag « outil de gate exécuté » est remis à zéro par phase.
- La phase exploit lit les découvertes via le **rendu du graphe** déjà présent dans le prompt.

## Laissé au constructeur (détails mineurs)
- Liste exacte des outils d'exploitation du gate (au moins `sqlmap`, `nuclei` ; éventuellement
  `wafw00f` exclu, outils d'injection inclus).
- Rédaction du prompt `exploit.md` (centré : exploiter les endpoints découverts, sqlmap sur
  paramètres, nuclei sur la cible, `report_finding` sur preuve, ne pas refaire la recon).
- Implémentation de l'extraction JSON équilibrée (helper partagé) et point d'injection de la correction.
