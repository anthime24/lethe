<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Léthé

> **Plateforme de pentest autonome, souveraine, pilotée par une IA locale.**

Dans la mythologie grecque, le **Léthé** est le fleuve de l'oubli : les âmes qui y boivent oublient tout. C'est exactement la promesse de ce projet — **le modèle d'IA n'a aucun souvenir, et ne voit jamais, les vraies données de ta cible.** Il raisonne uniquement sur des jetons anonymes ; les vraies valeurs ne quittent jamais ta machine.

---

## ⚠️ Usage autorisé uniquement

Léthé est un outil de **test d'intrusion**. Ne l'utilise que sur des systèmes **que tu possèdes** ou pour lesquels tu disposes d'une **autorisation écrite explicite**. L'utilisation contre des systèmes tiers sans autorisation est illégale. Les auteurs déclinent toute responsabilité en cas d'usage abusif. L'outil affiche cet avertissement à chaque lancement.

---

## Pourquoi

Les plateformes de pentest assistées par IA envoient en général les données brutes de la cible (IP, hôtes, identifiants, URLs) à un modèle, souvent hébergé par un tiers. C'est inacceptable en contexte sensible (clinique, OIV, données personnelles).

Léthé renverse le modèle : **une passerelle de confidentialité (Privacy Gateway)** tokenise toute valeur sensible **avant** qu'elle n'atteigne le modèle, et ne la réhydrate qu'au moment précis de l'exécution d'un outil, dans un conteneur isolé, en local. Le modèle, les logs et la mémoire longue ne contiennent **que des placeholders** (`URL_001`, `HOST_INTERNAL_002`, `CRED_001`…).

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
- **Orchestrateur** : boucle modèle ↔ outils ; le modèle choisit l'outil, l'orchestrateur exécute et lui renvoie une sortie tokenisée.
- **Mémoire deux étages** : mémoire de travail typée (fact graph) intra-campagne + leçons distillées inter-campagnes, avec filtre anti-fuite.
- **Knowledge Base** offline + outil `kb_search` ; **observabilité** (flux live + journal JSONL + résumé de fin), elle aussi en forme placeholder.
- **Rapport** final réhydraté **en local uniquement**.

## État du projet (honnête)

- ✅ **Campagne autonome validée de bout en bout** contre OWASP Juice Shop (modèle local `qwen2.5-coder:14b` sur GPU) : le modèle enchaîne **toute la méthodologie de reconnaissance jusqu'au scan de vulnérabilités** (`whatweb → wafw00f → naabu → katana → feroxbuster → ffuf → nuclei`), chaque outil s'exécute dans le conteneur, les sorties reviennent **re-tokenisées**, puis la phase se termine proprement et un rapport est produit, le vault purgé.
- ✅ **Invariant de confidentialité tenu et testé** : le modèle et les logs ne voient que des placeholders ; redaction *fail-closed* des champs écrits par le modèle.
- ✅ **Observabilité** : flux live, résumé de fin, et journal `events.jsonl` rejouable (en placeholders).
- ⚠️ **Profondeur / vrais findings à régler** : la validation atteint le scan de vulnérabilités mais n'a pas encore produit de finding exploitable — question de **réglage** (wordlists par défaut pour feroxbuster/ffuf, templates + durée pour nuclei, exploitation plus profonde, diligence du modèle), pas d'orchestration. C'est le prochain chantier.
- Suite de tests : **951 tests** (`python3 -m pytest`).

## Installation

```bash
git clone <ton-dépôt>/lethe.git && cd lethe
pip install -e .                      # installe la commande `lethe`

# Toolbox Docker (outils offensifs, hors-ligne) :
docker build -t lethe-toolbox:dev toolbox/

# Un modèle servi en OpenAI-compatible (Ollama, vLLM…) avec ≥ 20K de contexte.
# Avec Ollama, fixe le contexte via un Modelfile :
printf 'FROM <ton-modèle>\nPARAMETER num_ctx 32768\n' > Modelfile
ollama create <ton-modèle>-ctx32k -f Modelfile
```

> **Important (num_ctx)** : le préflight mesure le besoin (~20K tokens) et **refuse de démarrer** plutôt que de tronquer en silence. Les endpoints OpenAI-compat d'Ollama **ignorent** `options.num_ctx` — fixe le contexte côté moteur (Modelfile ci-dessus, ou flag de lancement pour vLLM).

## Usage

```bash
# scope.json : le périmètre autorisé
echo '{"targets": ["http://localhost:3000"], "description": "cible autorisee"}' > scope.json

lethe run \
  --scope scope.json \
  --model-url http://localhost:11434/v1 \
  --model-name <ton-modèle>-ctx32k \
  --num-ctx 32768 \
  --max-iter 25 \
  --report rapport.md
```

Pendant la campagne tu vois le **flux live** (chaque outil, chaque finding), puis un **résumé de fin**. À côté du rapport, un **journal structuré** `rapport.events.jsonl` (rejouable, en placeholders). Options : `--quiet` (silencieux), `-v` (verbeux), `--events <chemin>`, `--no-memory`, `--vault-ttl`, `--max-iter`.

```bash
lethe run --help      # toutes les options
```

## Tests

```bash
python3 -m pytest -q                       # toute la suite
python3 -m pytest tests/observability/ -v  # observabilité
python3 -m pytest tests/test_campaign_observer.py -v   # anti-fuite des logs
```

## Documentation

Les documents de conception et plans d'implémentation vivent dans [`docs/`](docs/) :

- Conception principale : [`docs/design/2026-11-12-plateforme-pentest-autonome-souveraine-design.md`](docs/design/2026-11-12-plateforme-pentest-autonome-souveraine-design.md)
- Fact graph + Knowledge Base : [`docs/design/2026-11-18-lethe-factgraph-kb-design.md`](docs/design/2026-11-18-lethe-factgraph-kb-design.md)
- Observabilité : [`docs/design/2026-11-25-lethe-observabilite-design.md`](docs/design/2026-11-25-lethe-observabilite-design.md)
- Les plans correspondants sont dans [`docs/plans/`](docs/plans/).

## Confidentialité : le modèle de menace

- Le modèle d'IA ne reçoit **jamais** de valeur réelle (IP, hôte, domaine, URL, email, identifiant) — uniquement des placeholders déterministes.
- Les sorties d'outils sont **re-tokenisées** avant de revenir au modèle.
- La mémoire longue et les journaux ne contiennent **aucune** valeur réelle (filtre anti-fuite + redaction fail-closed à la frontière des logs).
- Seul le **rapport final**, généré en local, est réhydraté avec les vraies valeurs.
- Le vault est **éphémère** (RAM, TTL) et purgé à la fin ou à l'interruption.

## Licence & propriété

Léthé est publié sous licence **GNU AGPL-3.0-or-later** (voir [`LICENSE`](LICENSE) et [`NOTICE`](NOTICE)).

**Copyright (C) 2026 Antonin Amouyal.** La licence AGPL n'emporte **aucun transfert de propriété** : l'auteur reste titulaire du droit d'auteur. L'AGPL garantit que toute version modifiée ou tout **service réseau** bâti sur Léthé doit, à son tour, rester open source sous AGPL et en fournir le code source — ce qui empêche l'appropriation fermée du projet.

Les contributions sont bienvenues via *pull request* ; le dépôt officiel et la direction du projet restent sous le contrôle du mainteneur.

## Pile technique

Python 3.12+ · `cryptography` (vault) · MCP SDK · Docker SDK · `httpx` · pytest/ruff/pyright. Aucune dépendance réseau au moment de l'exécution des tests.
