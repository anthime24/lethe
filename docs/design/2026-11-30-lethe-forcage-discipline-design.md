<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Léthé — Forçage de la discipline opératoire (scaffolding en code)

**Date** : 2026-11-30
**Statut** : conception, en attente de validation
**Auteur** : Antonin Amouyal (+ Claude)

## Intention et pourquoi

Les campagnes réelles (benchmark runs #7–#10) montrent un invariant : **aucun modèle
local testé ne « ferme la boucle » trouver → prouver → enregistrer**. Trois modes d'échec
observés, tous malgré un prompt de discipline explicite :

- **Boucle** : le 14B relance le même outil jusqu'à 21 fois (`whatweb ×21`) sans avancer.
- **Note-spam** : le 32B (coder #8 *et* instruct #10) exécute 1–2 outils puis émet 28+ « faits »
  d'affilée sans jamais relancer un outil ni exploiter.
- **Clôture prématurée** : le modèle dit « recon terminée » après la seule reconnaissance,
  sans avoir lancé la découverte de contenu (feroxbuster) ni tenté d'exploitation.

**Le prompt a échoué** (il a changé le symptôme, pas le résultat). On déplace donc la
discipline du *texte* vers le *code* : la boucle d'orchestration **force** la progression.

**Métrique de réussite** : un modèle local déjà disponible (ex. `qwen2.5:32b-instruct`)
atteint la découverte de contenu et tente l'exploitation sans caler — objectif cible,
**au moins 1 finding réel** sur Juice Shop.

## Objectifs

- **G1 — Anti-doublon** : un appel d'outil identique (même nom + mêmes arguments) n'est
  **pas ré-exécuté** ; le modèle est informé et redirigé.
- **G2 — Gating de phase** : la phase **ne peut pas se clore** (PHASE_COMPLETE / STOP) tant
  qu'au moins un outil de **découverte de contenu** n'a pas réellement tourné.
- **G3 — Anti-note-spam** : le modèle ne peut pas émettre plus de `N` faits **consécutifs**
  sans exécuter d'outil ; au-delà, le fait est refusé avec un message de forçage qui exige
  une action.

## Non-objectifs

- Ne touche **pas** à la confidentialité (tokenisation/redaction), au serveur MCP, à la
  mémoire longue, ni au graphe de faits (routage inchangé).
- N'ajoute, ne retire, ne modifie **aucun** outil.
- Ne rend pas le modèle « plus intelligent » : on contraint son **flux**, pas son savoir.

## Anti-objectifs (ce qui serait un échec même si ça « marche »)

- **Casser une campagne déjà saine** : un modèle qui fait la recon *incluant la découverte
  de contenu* puis conclut doit toujours conclure normalement.
- **Créer une boucle infinie** : `max_iterations` reste le plafond dur et unique de terminaison.
- **Altérer la correction des findings/facts** : le routage et la validation existants ne changent pas.

## Contraintes

- Tout le forçage vit dans l'orchestrateur (`run_phase` / `_execute_tool`), et les corrections
  reviennent au modèle par un **canal existant rendu dans le prompt**.
- Les seuils sont des **constantes de module** (ajustables pour le benchmark).
- **TDD** ; les 957 tests restent verts ; chaque garde a ses tests d'acceptation.
- Messages correctifs = **chaînes statiques écrites en dur** (donc detect()-propres, aucune
  vraie valeur) ; ils référencent les jetons opaques comme le reste du prompt.

## Approches envisagées

1. **Souffler (doux)** : sur dérapage, glisser un rappel et laisser le modèle décider.
   *Rejeté* : on a déjà la preuve que ces modèles ignorent les consignes ; un rappel de plus
   serait probablement ignoré aussi.
2. **Hybride** : forcer le structurel sûr, souffler le reste.
   *Écarté par décision* au profit du tout-forcer.
3. **Forcer (dur) — RETENU** (décision utilisateur 2026-11-30) : le code bloque/override
   physiquement. Plus de chances de produire une faille ; conçu pour ne pas casser les
   campagnes saines et borné par `max_iterations`.

## Le « comment » décidé

### Canal de correction
Ajouter `CampaignState.corrections: list[str]`. `_build_messages` injecte chaque correction
en attente comme message `user` **après l'historique d'outils et avant le contrat**
(donc toujours vue, et nettoyée à chaque tour après injection). Ce canal unique sert les
trois gardes. *(La fusion `_coalesce_same_role` déjà en place garde l'alternance des rôles.)*

### G1 — Anti-doublon (`_execute_tool` / avant exécution)
- Maintenir un ensemble de signatures `(tool_name, json_args_canonique)` des appels **exécutés**.
- Sur une signature déjà vue : **ne pas exécuter**. À la place, pousser une correction
  « ⚠ Appel en double ignoré : `{tool}`. Son résultat est déjà au-dessus. Lance un **autre**
  outil, ou passe à la découverte de contenu. » et émettre un événement d'observabilité
  (ex. `tool_call` avec `withheld=["duplicate"]`, ou un `kind` dédié).
- S'applique aux **deux** points d'appel (tool_use structuré *et* appel en texte).

### G2 — Gating de phase (chemin de clôture)
- `CONTENT_DISCOVERY_TOOLS = {"feroxbuster", "ffuf", "katana"}` (set de module ; vérifié contre
  `lethe/mcp/tools.py` — les autres outils exposés sont ports/empreinte/vulns/sous-domaines).
- Suivre `content_discovery_done: bool` (vrai dès qu'un de ces outils s'exécute).
- Quand le modèle atteint le `break` de fin de phase avec `reason ∈ {stop, phase_complete}`
  **et** que la porte n'est pas franchie : **ne pas clore**. Pousser une correction
  « Tu ne peux pas conclure : aucun outil de découverte de contenu n'a tourné. Lance
  feroxbuster sur la cible (jeton opaque). » et **continuer** la boucle.
- Terminaison : bornée par `max_iterations`. (Option laissée au builder : un compteur de
  blocages `K` au-delà duquel on laisse conclure, pour éviter un spin pathologique — à
  n'ajouter que si un run réel le justifie.)
- Une clôture `unparsed_content` (texte non reconnu) **n'est pas** gatée : seuls les signaux
  explicites de fin le sont (sinon on piégerait un modèle qui part en vrille textuelle).

### G3 — Anti-note-spam (chemin `fact`)
- Compteur `consecutive_facts` : +1 à chaque fait émis, **remis à 0** à toute exécution d'outil.
- Au-delà de `MAX_CONSECUTIVE_FACTS` (proposé : 3) : le fait **n'est pas ajouté au graphe** ;
  pousser une correction « Tu as enregistré {n} faits sans agir. Tu enregistreras plus tard —
  lance un outil MAINTENANT. » et continuer. Les faits déjà ajoutés restent.

## Décisions de constructeur réglées (builder-check 2026-11-30)

- **Tolérance de doublon = 0** : le premier ré-appel identique est bloqué.
- **Signature d'appel** = `(nom, json.dumps(args, sort_keys=True, ensure_ascii=False))`.
- **`CONTENT_DISCOVERY_TOOLS = {"feroxbuster", "ffuf", "katana"}`** (vérifié contre le MCP).
- **`MAX_CONSECUTIVE_FACTS = 3`** (ajustable).
- **Un finding remet aussi `consecutive_facts` à 0** (c'est de la progression).
- **G2 ne gate que les signaux explicites** stop/phase_complete ; au plafond `max_iterations`,
  la raison reste `max_iterations`.
- **Pas de compteur `K`** par défaut (on se fie à `max_iterations`) ; à n'ajouter que si un run réel le justifie.

## Ce qui reste au builder

- La forme exacte des **événements d'observabilité** émis par chaque garde.
- La **formulation française** finale des messages correctifs.
- L'ordre des tests TDD (un par garde + non-régression des campagnes saines).
