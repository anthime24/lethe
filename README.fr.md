<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Léthé

> **Plateforme de pentest autonome, souveraine, pilotée par une IA locale.**

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE) · 🇬🇧 [English version](README.md)

Dans la mythologie grecque, le **Léthé** est le fleuve de l'oubli : les âmes qui y boivent oublient tout. C'est exactement la promesse de ce projet — **le modèle d'IA n'a aucun souvenir, et ne voit jamais, les vraies données de ta cible.** Il raisonne uniquement sur des jetons anonymes ; les vraies valeurs ne quittent jamais ta machine.

---

## ⚠️ Usage autorisé uniquement

Léthé est un outil de **test d'intrusion**. Ne l'utilise que sur des systèmes **que tu possèdes** ou pour lesquels tu disposes d'une **autorisation écrite explicite**. L'utilisation contre des systèmes tiers sans autorisation est illégale. Les auteurs déclinent toute responsabilité en cas d'usage abusif. L'outil affiche cet avertissement à chaque lancement.

---

## Pourquoi

Les plateformes de pentest assistées par IA envoient en général les données brutes de la cible (IP, hôtes, identifiants, URLs) à un modèle, souvent hébergé par un tiers. C'est inacceptable en contexte sensible (clinique, OIV, données personnelles).

Léthé renverse le modèle : une **passerelle de confidentialité (Privacy Gateway)** tokenise toute valeur sensible **avant** qu'elle n'atteigne le modèle, et ne la réhydrate qu'au moment précis de l'exécution d'un outil, dans un conteneur isolé, en local. Le modèle, les logs et la mémoire longue ne contiennent **que des placeholders** (`URL_001`, `HOST_INTERNAL_002`, `CRED_001`…).

## Comment ça marche

```
        Modèle IA local  ──(placeholders only)──►  Orchestrateur
             ▲                                           │
             │ sorties re-tokenisées                     │ appel d'outil (placeholder)
             │                                           ▼
        Privacy Gateway  ◄──réhydratation éphémère──►  Toolbox MCP (conteneur Docker)
          (vault chiffré en RAM)                         nmap / nuclei / httpx / sqlmap …
                                                            │
                                                            ▼
                                                        la cible
```

- **Privacy Gateway** : vault éphémère par campagne (chiffrement Fernet en RAM, jamais sur disque), placeholders déterministes, contrôle d'exfiltration par arguments typés, re-tokenisation des sorties.
- **Toolbox MCP** : chaque outil (nmap, nuclei, httpx, katana, sqlmap, ffuf…) exécuté dans une image Docker durcie, hors-ligne, non-root, avec vérification de la chaîne d'approvisionnement (hash sha256 épinglés).
- **Orchestrateur** : boucle modèle ↔ outils ; le modèle choisit l'outil, l'orchestrateur exécute et renvoie une sortie tokenisée. Il mène une **campagne à deux phases** (reconnaissance → exploitation) avec des **gardes de discipline** et un canal de reporting par outils (ci-dessous).
- **Mémoire deux étages** : mémoire de travail typée (fact graph) intra-campagne + leçons distillées inter-campagnes, avec filtre anti-fuite.
- **Observabilité** : flux live, journal `events.jsonl` rejouable, et un **journal lisible** (`journal.md`) qui consigne ce que le modèle *fait* et ce qu'il *pense* — le tout en placeholders.
- **Rapport** final réhydraté **en local uniquement**.

### Gardes de discipline & reporting

Les modèles locaux sont capables mais indisciplinés. Léthé contraint la boucle en **code**, pas seulement par le prompt :

- **G1** bloque les appels d'outils en double ; **G2** garde chaque phase sur une classe d'outil requise (découverte de contenu en recon, outil d'exploitation en exploit) ; **G3** plafonne le note-spam.
- **Reporting-as-a-tool** : findings et facts sont de vrais outils (`report_finding`, `record_fact`) offerts au modèle à chaque tour — un modèle agentique qui pilote le canal d'outils peut enfin rapporter (un repli texte-JSON reste pour les autres).
- **Parseur tolérant** : un JSON mal formé mais récupérable est quand même lu, et un contenu non parsé ne clôt jamais silencieusement une phase.

## État du projet (honnête)

- ✅ **Campagne autonome validée de bout en bout** contre des cibles vulnérables locales (OWASP Juice Shop, DVWA, Mutillidae) avec un modèle local (`qwen3.5:35b-a3b` sur RTX 4090). Le modèle enchaîne la vraie chaîne : recon (`whatweb → wafw00f → naabu → httpx → katana → feroxbuster`) → **exploitation** (`nuclei`, `sqlmap` sur les endpoints découverts). Chaque outil s'exécute dans le conteneur, les sorties reviennent **re-tokenisées**.
- ✅ **Invariant de confidentialité tenu et testé** : le modèle et les logs ne voient que des placeholders ; redaction *fail-closed* des champs écrits par le modèle.
- ✅ **Le canal de reporting fonctionne** : facts et findings passent par des outils dédiés ; le découpage en deux phases fait pivoter le modèle vers une vraie exploitation.
- ⚠️ **Les findings confirmés dépendent du modèle et de la cible** : atteindre un finding exploité confirmé dépend de la profondeur agentique du modèle et de la forme de la cible (les apps paramétrées classiques comme DVWA s'exploitent facilement ; les SPA sont plus dures). C'est une frontière de capacité modèle, pas un défaut d'orchestration. Voir [`docs/`](docs/).
- Suite de tests : **1023 tests** (`python3 -m pytest`).

## Installation

```bash
git clone https://github.com/<toi>/lethe.git && cd lethe
pip install -e .                      # installe la commande `lethe`

# Toolbox Docker (outils offensifs, hors-ligne) :
docker build -t lethe-toolbox:dev toolbox/

# Un modèle servi en OpenAI-compatible (Ollama, vLLM…) avec ≥ 20K de contexte.
# Avec Ollama, fixe le contexte via un Modelfile :
printf 'FROM <ton-modèle>\nPARAMETER num_ctx 20000\n' > Modelfile
ollama create <ton-modèle>-ctx20k -f Modelfile
```

> **Important (num_ctx)** : le préflight mesure le besoin (~20K tokens) et **refuse de démarrer** plutôt que de tronquer en silence. L'endpoint OpenAI-compat d'Ollama **ignore** `options.num_ctx` sur certains builds — fixe le contexte côté moteur (Modelfile ci-dessus, ou flag de lancement pour vLLM). Précharge le modèle avant un run pour éviter un timeout de chargement à froid.

## Usage

```bash
# scope.json : le périmètre autorisé (voir examples/scope.example.json)
echo '{"targets": ["http://localhost:3000"], "credentials": {}, "description": "cible autorisee"}' > scope.json

lethe run \
  --scope scope.json \
  --model-url http://localhost:11434/v1 \
  --model-name <ton-modèle>-ctx20k \
  --num-ctx 20000 \
  --max-iter 25 \
  --report report.md
```

Pendant la campagne tu vois le **flux live** (chaque outil, chaque finding), puis un **résumé de fin**. À côté du rapport :

- **`report.md`** : le rapport final centré sur les findings (réhydraté, local).
- **`report.journal.md`** : un journal lisible, pas à pas, de ce que le modèle a **fait** et **pensé**, phase par phase (idéal pour comprendre et déboguer un run).
- **`report.events.jsonl`** : un journal d'événements structuré rejouable (placeholders uniquement).

Options : `--quiet`, `-v` (verbeux), `--journal <chemin>`, `--events <chemin>`, `--no-memory`, `--vault-ttl`, `--max-iter`. `lethe run --help` pour tout.

## Tests

```bash
python3 -m pytest -q                       # toute la suite
python3 -m pytest tests/observability/ -v  # observabilité
python3 -m pytest tests/test_campaign_observer.py -v   # anti-fuite des logs
```

## Confidentialité : le modèle de menace

- Le modèle d'IA ne reçoit **jamais** de valeur réelle (IP, hôte, domaine, URL, email, identifiant) — uniquement des placeholders déterministes.
- Les sorties d'outils sont **re-tokenisées** avant de revenir au modèle.
- La mémoire longue et les journaux ne contiennent **aucune** valeur réelle (filtre anti-fuite + redaction fail-closed à la frontière des logs).
- Seul le **rapport final**, généré en local, est réhydraté avec les vraies valeurs.
- Le vault est **éphémère** (RAM, TTL) et purgé à la fin ou à l'interruption.

## Licence & propriété

Léthé est publié sous licence **GNU AGPL-3.0-or-later** (voir [`LICENSE`](LICENSE) et [`NOTICE`](NOTICE)).

**Copyright (C) 2026 Antonin Amouyal.** La licence AGPL n'emporte **aucun transfert de propriété** : l'auteur reste titulaire du droit d'auteur. L'AGPL garantit que toute version modifiée ou tout **service réseau** bâti sur Léthé doit, à son tour, rester open source sous AGPL et en fournir le code source — ce qui empêche l'appropriation fermée du projet.

Les contributions sont bienvenues via *pull request* ; le dépôt officiel et la direction du projet restent sous le contrôle du mainteneur. Voir [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Pile technique

Python 3.12+ · `cryptography` (vault) · MCP SDK · Docker SDK · `httpx` · pytest/ruff/pyright. Aucune dépendance réseau au moment de l'exécution des tests.
