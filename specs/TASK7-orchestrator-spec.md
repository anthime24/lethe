# Tâche 7 — Orchestrateur, rôles (méthodologie web) et qualification des findings

## Contexte

L'orchestrateur est la boucle principale qui pilote le modèle local
(Qwen2.5-Coder-32B) à travers les phases d'un pentest web. Le modèle est
unique (un seul GPU) ; les « agents » sont des **rôles = prompts** chargés
depuis des méthodologies Markdown.

## Fichiers à créer

```
lethe/orchestrator/__init__.py
lethe/orchestrator/loop.py       # Boucle principale
lethe/orchestrator/roles.py      # Chargement des rôles/méthodologies
lethe/orchestrator/qualifier.py  # Qualification des findings
methodologies/web.md             # Méthodologie web (clean-room)
tests/orchestrator/test_qualifier.py
tests/orchestrator/test_loop.py
```

## Dépendances (déjà implémentées, NE PAS MODIFIER)

Toutes les interfaces de la Tâche 5 (spec TASK5) :
- `McpServer.run_tool(tool_name, args) -> dict`
- `McpServer.list_tools() -> list[dict]`

Le client modèle (Tâche 6, à implémenter en parallèle ou à mocker) :
```python
# lethe/model/client.py
class ModelClient:
    def complete(
        self,
        messages: list[dict],
        tools: list[dict] | None = None,
    ) -> ModelResponse: ...

# lethe/model/context.py
def summarize_tool_output(
    text: str, budget_tokens: int, model: ModelClient
) -> str: ...
```

Gateway (Phase A) : `PrivacyVault`, `tokenize`, `sanitize_output`.

## Interfaces à implémenter

### `lethe/orchestrator/qualifier.py`

```python
# SPDX-License-Identifier: Apache-2.0
"""Qualification des findings : discipline de preuve par impact démontré."""

from dataclasses import dataclass
from enum import Enum

class FindingStatus(str, Enum):
    """Statut d'un finding par niveau de preuve."""
    EXPLOITED = "exploited"      # Impact démontré : donnée extraite, shell obtenu
    CONFIRMED = "confirmed"      # Vulnérabilité prouvée : requête + réponse différentielle
    UNCONFIRMED = "unconfirmed"  # Signal faible : status code, banner, heuristique

class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

@dataclass
class Finding:
    """Un finding de pentest. Tous les champs sont en forme placeholder."""
    title: str
    status: FindingStatus
    severity: Severity
    technique: str           # Ce qui a été fait
    evidence: str            # Preuve : requête, réponse, données extraites (PLACEHOLDERS)
    target: str              # Cible (placeholder)
    remediation: str = ""

def qualify(finding_draft: dict) -> Finding:
    """Applique la discipline de qualification.

    Règles :
    - EXPLOITED : requiert evidence contenant une donnée extraite OU un
      indicateur d'exécution (shell, injection réussie avec output)
    - CONFIRMED : requiert evidence contenant une requête ET une réponse
      différentielle (deux requêtes, deux résultats différents)
    - UNCONFIRMED : tout le reste (status code seul, banner, heuristique)

    Rétrogradations automatiques :
    - Un finding avec seulement un HTTP 200 sur une route → UNCONFIRMED, severity ≤ LOW
    - Un finding sans evidence → UNCONFIRMED, severity = INFO
    - Un finding EXPLOITED sans donnée extraite dans evidence → CONFIRMED
    - Un finding CONFIRMED sans requête dans evidence → UNCONFIRMED

    Bornes de sévérité :
    - UNCONFIRMED : max MEDIUM
    - CONFIRMED sans extraction : max HIGH
    - EXPLOITED : pas de plafond

    finding_draft est un dict avec les clés : title, status, severity,
    technique, evidence, target, remediation (optionnel).
    """
    ...
```

### `lethe/orchestrator/roles.py`

```python
# SPDX-License-Identifier: Apache-2.0
"""Chargement des rôles et méthodologies depuis des fichiers Markdown."""

from dataclasses import dataclass
from pathlib import Path

@dataclass(frozen=True)
class Role:
    """Un rôle = un prompt système + une méthodologie."""
    name: str
    system_prompt: str
    methodology: str       # Contenu Markdown de la méthodologie
    phase: str             # Phase du pentest (recon, scan, exploit, post)

def load_role(name: str, methodology_dir: Path | None = None) -> Role:
    """Charge un rôle depuis le fichier methodologies/<name>.md.

    Le fichier Markdown a un frontmatter YAML :
    ---
    name: web
    phase: recon  # ou scan, exploit, post, report
    prompt: |
      Tu es un expert en sécurité web. Tu analyses les résultats et
      décides des prochaines étapes selon la méthodologie ci-dessous.
    ---

    Le reste du fichier est la méthodologie.
    """
    ...

def list_roles(methodology_dir: Path | None = None) -> list[str]:
    """Liste les rôles disponibles."""
    ...
```

### `lethe/orchestrator/loop.py`

```python
# SPDX-License-Identifier: Apache-2.0
"""Boucle d'orchestration : le modèle choisit les outils, l'orchestrateur exécute."""

from dataclasses import dataclass, field
from lethe.orchestrator.qualifier import Finding, qualify
from lethe.orchestrator.roles import Role, load_role
from lethe.model.client import ModelClient
from lethe.mcp.server import McpServer

@dataclass
class CampaignState:
    """État d'une campagne en cours."""
    scope: list[str]           # Cibles autorisées (placeholders ou valeurs)
    target_description: str    # Description tokenisée de la cible
    findings: list[Finding] = field(default_factory=list)
    tool_history: list[dict] = field(default_factory=list)
    current_phase: str = "recon"
    max_iterations: int = 50   # Kill-switch : arrêt après N itérations
    iteration: int = 0

class Orchestrator:
    """Boucle modèle ↔ MCP.

    Le modèle reçoit :
    - Le prompt système du rôle actif
    - La méthodologie (Markdown)
    - L'état de la campagne (findings, historique résumé)
    - Les outils disponibles (via MCP)
    - Les leçons pertinentes de la mémoire longue (injectées par Tâche 11)

    Le modèle répond avec :
    - Un appel d'outil (tool_use) → exécuté via McpServer.run_tool()
    - Un finding (à qualifier)
    - Une décision de passer à la phase suivante
    - Un signal d'arrêt (plus rien à faire)

    Le contexte est résumé quand il dépasse le budget token du modèle
    (Qwen-32B : ~32k tokens de contexte utile).
    """

    def __init__(
        self,
        model: ModelClient,
        mcp: McpServer,
        state: CampaignState,
        context_budget: int = 24000,  # tokens réservés au contexte
    ) -> None: ...

    def run_phase(self, role_name: str) -> list[Finding]:
        """Exécute une phase complète (recon, scan, exploit...).

        Boucle :
        1. Construire le contexte (rôle + état + historique résumé + leçons)
        2. Appeler model.complete(messages, tools=mcp.list_tools())
        3. Si tool_use → mcp.run_tool() → ajouter résultat à l'historique
        4. Si finding → qualify() → ajouter à state.findings
        5. Si phase_complete ou stop → retourner les findings
        6. Si state.iteration >= max_iterations → kill-switch, retourner

        Le contexte est résumé (summarize_tool_output) quand il dépasse
        context_budget tokens.

        Retourne les findings trouvés pendant cette phase.
        """
        ...

    def run_campaign(self) -> list[Finding]:
        """Exécute toutes les phases d'une campagne web.

        Phases en ordre : recon → scan → exploit → post
        Chaque phase charge son rôle via load_role().
        """
        ...

    def inject_lessons(self, lessons: list[dict]) -> None:
        """Injecte des leçons de la mémoire longue dans le contexte.

        Les leçons sont déjà dé-identifiées (aucune valeur réelle).
        Appelé par le campaign manager (Tâche 11/12) au démarrage.
        """
        ...
```

### `methodologies/web.md` — Méthodologie web

```markdown
---
name: web
phase: recon
prompt: |
  Tu es un expert en sécurité web. Tu effectues un test d'intrusion
  méthodique sur la cible désignée. Suis la méthodologie ci-dessous
  étape par étape. Pour chaque finding, fournis la preuve complète
  (requête exacte et réponse). Ne déclare CONFIRMED que si tu as
  une preuve différentielle. Ne déclare EXPLOITED que si tu as
  extrait des données ou obtenu une exécution.
---

# Méthodologie Web — Léthé v1

## Phase 1 : Reconnaissance

1. **Découverte de technologies** : `whatweb` sur la cible
2. **Détection WAF** : `wafw00f` pour identifier les protections
3. **Scan de ports web** : `naabu` sur les ports 80,443,8080,8443,8000,3000
4. **Crawl** : `katana` pour découvrir les routes et les paramètres
5. **Découverte de contenu** : `feroxbuster` ou `ffuf` avec une wordlist adaptée

## Phase 2 : Scan de vulnérabilités

1. **Scan nuclei** : templates par sévérité (critical, high, medium)
2. **Identification des technologies** : `httpx` avec détection de stack
3. **Fingerprinting** : analyser les headers, cookies, error pages

## Phase 3 : Exploitation

Pour chaque point d'entrée trouvé :

1. **Injection SQL** : `sqlmap` sur les paramètres injectables
   - Preuve requise : extraction de données (table/colonne/valeur)
   - Status : EXPLOITED si données extraites, CONFIRMED si injectable
2. **XSS** : test manuel via les paramètres reflétés trouvés par le crawl
   - Preuve requise : payload exécuté (réponse contenant le payload)
3. **Directory traversal** : test des paramètres de fichier
4. **SSRF** : test des paramètres d'URL
5. **Auth bypass** : test des endpoints protégés sans auth

## Phase 4 : Post-exploitation et rapport

1. Consolider tous les findings avec preuves
2. Vérifier chaque finding (pas de faux positif)
3. Classer par sévérité et impact business

## Règles de qualification

- Un HTTP 200 seul ne prouve rien → UNCONFIRMED
- Un status code différentiel (200 vs 403, ou taille différente) → CONFIRMED
- Une donnée extraite (DB dump, fichier lu, shell) → EXPLOITED
- Sans preuve → UNCONFIRMED, severity ≤ LOW
```

## Carry-forwards

1. **Findings en forme placeholder** : `evidence` ne contient que des
   placeholders, jamais de valeurs réelles.
2. **Un seul modèle** : pas de multi-agent parallèle, les rôles se relaient.
3. **Budget contexte serré** : résumer les sorties d'outils avec
   `summarize_tool_output` quand ça dépasse ~24k tokens.
4. **Kill-switch** : `max_iterations` borne le nombre de tours. Un SIGINT
   interrompt proprement + `vault.purge()`.
5. **Leçons injectées** : au démarrage, les leçons pertinentes de la mémoire
   longue sont ajoutées au contexte initial du modèle.

## Contraintes globales

- Python 3.12+
- `# SPDX-License-Identifier: Apache-2.0` en tête de chaque fichier
- Clean-room : aucune ligne copiée de DarkMoon ou PentAGI
- Méthodologie web.md : structure inspirée, contenu 100% original
