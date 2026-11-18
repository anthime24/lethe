# Tâche 12 — Campagne bout en bout + rapport + réutilisation des leçons

## Contexte

La tâche d'assemblage final : une campagne de pentest autonome complète
sur OWASP Juice Shop en lab local. Prouve que TOUTES les briques
fonctionnent ensemble et que l'invariant de souveraineté tient de bout
en bout.

## Fichiers à créer

```
lethe/campaign.py              # Assemblage campagne
lethe/report.py                # Génération de rapport
lethe/cli.py                   # Point d'entrée CLI
bench/juice-shop/compose.yml   # Lab Juice Shop
tests/test_end_to_end.py       # Test e2e (marqué @pytest.mark.e2e)
```

## Dépendances (toutes les phases)

```python
# Phase A — Privacy Gateway
from lethe.gateway.vault import PrivacyVault, Category
from lethe.gateway.tokenizer import tokenize, register_credentials, detect, PLACEHOLDER_ANY_RE
from lethe.gateway.gateway import CommandGateway

# Phase B — MCP + Toolbox (Tâche 5)
from lethe.mcp.server import McpServer
from lethe.mcp.guard import ExecutionGuard

# Phase C — Modèle + Orchestration (Tâches 6, 7)
from lethe.model.client import ModelClient
from lethe.model.context import summarize_tool_output
from lethe.orchestrator.loop import Orchestrator, CampaignState
from lethe.orchestrator.qualifier import Finding, FindingStatus

# Phase D — Mémoire (Tâches 8, 9, 10, 11)
from lethe.memory.episodic import EpisodicMemory
from lethe.memory.longterm import LongTermMemory, Lesson
from lethe.memory.distill import distill
from lethe.memory.verify import verify_lesson
from lethe.memory.embedder import LocalEmbedder
```

## Interfaces à implémenter

### `lethe/campaign.py`

```python
# SPDX-License-Identifier: Apache-2.0
"""Assemblage d'une campagne de pentest autonome."""

import signal
from dataclasses import dataclass, field
from pathlib import Path

from lethe.gateway.vault import PrivacyVault
from lethe.gateway.gateway import CommandGateway
from lethe.gateway.tokenizer import tokenize, register_credentials
from lethe.mcp.server import McpServer
from lethe.mcp.guard import ExecutionGuard
from lethe.model.client import ModelClient
from lethe.orchestrator.loop import Orchestrator, CampaignState
from lethe.orchestrator.qualifier import Finding
from lethe.memory.episodic import EpisodicMemory
from lethe.memory.longterm import LongTermMemory
from lethe.memory.distill import distill

@dataclass
class Scope:
    """Périmètre de la campagne."""
    targets: list[str]           # URLs ou hosts cibles
    credentials: dict[str, str] = field(default_factory=dict)  # user: password (optionnel)
    description: str = ""        # Description libre

@dataclass
class CampaignResult:
    """Résultat d'une campagne complète."""
    findings: list[Finding]
    lessons_distilled: int       # Nombre de leçons persistées
    lessons_rejected: int        # Nombre de leçons rejetées par le filtre
    vault: PrivacyVault          # Pour la réhydratation du rapport
    duration_seconds: float

def run_campaign(
    scope: Scope,
    model: ModelClient,
    longterm: LongTermMemory | None = None,
    vault_ttl: int = 86400,
    max_iterations: int = 50,
) -> CampaignResult:
    """Exécute une campagne de pentest autonome complète.

    Flux :
    1. BANNIÈRE : afficher "Usage autorisé uniquement"
    2. Créer le vault éphémère
    3. Tokeniser le scope :
       - register_credentials pour les identifiants
       - tokenize pour les URLs/hosts
    4. Créer le McpServer avec le vault et le scope
    5. Créer la mémoire épisodique
    6. Si longterm disponible : injecter les leçons pertinentes
       (via LongTermMemory.search sur la description tokenisée)
    7. Créer l'orchestrateur et lancer la campagne (recon → exploit)
    8. DISTILLATION : transformer les findings en leçons dé-identifiées
       - distill(episodic, vault, model, longterm)
       - Seules les leçons vérifiées sont persistées
    9. PURGE : vault.purge() + episodic.clear()
    10. Retourner CampaignResult

    KILL-SWITCH : SIGINT → arrêt propre :
    - Interrompre l'orchestrateur
    - vault.purge() + episodic.clear()
    - Aucune valeur réelle ne survit
    """
    ...
```

### `lethe/report.py`

```python
# SPDX-License-Identifier: Apache-2.0
"""Génération du rapport de pentest — SEUL endroit où les valeurs sont réhydratées pour l'humain."""

from lethe.campaign import CampaignResult
from lethe.gateway.vault import PrivacyVault

def build_report(result: CampaignResult, vault: PrivacyVault) -> str:
    """Construit un rapport Markdown pour l'humain.

    Le rapport contient les VRAIES VALEURS (IPs, URLs, hosts) car il est
    destiné à l'opérateur humain, dans le périmètre. Il n'est JAMAIS
    passé au modèle.

    Structure :
    # Rapport de pentest — [cible réhydratée]

    ## Résumé
    - Date, durée
    - Nombre de findings par sévérité
    - Nombre de leçons capitalisées

    ## Findings

    ### [titre réhydraté] — [sévérité] ([statut])
    **Cible** : [URL/host réhydraté]
    **Technique** : [description]
    **Preuve** :
    ```
    [evidence réhydratée — requête et réponse]
    ```
    **Remédiation** : [conseil]

    ---

    La réhydratation utilise vault.rehydrate(ph, allow_secret=True)
    car le rapport est pour l'opérateur autorisé.

    Retourne le Markdown complet.
    """
    ...
```

### `lethe/cli.py`

```python
# SPDX-License-Identifier: Apache-2.0
"""CLI Léthé : point d'entrée pour les campagnes de pentest."""

import argparse
import json
import sys
from pathlib import Path

def main() -> None:
    """Point d'entrée : `lethe run --scope scope.json`

    scope.json :
    {
        "targets": ["http://target:3000"],
        "credentials": {"admin": "admin123"},
        "description": "OWASP Juice Shop lab"
    }

    Options :
    --scope FILE      : fichier JSON du scope
    --model-url URL   : endpoint du modèle (défaut: http://localhost:8000/v1)
    --db-url URL      : URL PostgreSQL pour la mémoire longue (optionnel)
    --max-iter N      : kill-switch (défaut: 50)
    --report FILE     : chemin du rapport (défaut: report.md)
    --no-memory       : désactiver la mémoire longue
    --vault-ttl N     : TTL du vault en secondes (défaut: 86400)

    Bannière au démarrage :
    ══════════════════════════════════════════════════════
    ⚠  USAGE AUTORISÉ UNIQUEMENT
    Cette plateforme est destinée à des tests d'intrusion
    AUTORISÉS sur des systèmes que vous possédez ou êtes
    explicitement mandaté à tester.
    ══════════════════════════════════════════════════════
    """
    ...
```

### `bench/juice-shop/compose.yml`

```yaml
# SPDX-License-Identifier: Apache-2.0
# Lab Juice Shop pour les tests e2e de Léthé
services:
  juice-shop:
    image: bkimminich/juice-shop:latest
    ports:
      - "3000:3000"
    environment:
      - NODE_ENV=unsafe
    restart: unless-stopped
    # Pas de volume : les données de test sont jetables
```

## Invariants à vérifier dans le test e2e

Le test `tests/test_end_to_end.py` (marqué `@pytest.mark.e2e`) DOIT
vérifier ces propriétés :

```python
@pytest.mark.e2e
class TestEndToEnd:
    def test_campaign_finds_vulnerabilities(self, campaign_result):
        """(a) La campagne trouve au moins N findings qualifiés."""
        confirmed = [f for f in campaign_result.findings
                     if f.status != FindingStatus.UNCONFIRMED]
        assert len(confirmed) >= 3  # Au moins 3 findings confirmés/exploités

    def test_report_contains_real_values(self, campaign_result, vault):
        """(b) Le rapport contient les vraies valeurs (pour l'opérateur)."""
        report = build_report(campaign_result, vault)
        # Le rapport doit contenir les IPs/URLs réelles
        assert "juice-shop" in report.lower() or "3000" in report

    def test_no_real_values_in_memory(self, longterm, real_values):
        """(c) AUCUN log ni mémoire longue ne contient de valeur réelle."""
        # Lister toutes les leçons
        all_lessons = longterm.list_all()
        for lesson in all_lessons:
            lesson_text = str(lesson)
            for value in real_values:
                assert value not in lesson_text, \
                    f"FUITE : '{value}' trouvée dans la mémoire longue"

    def test_second_campaign_reuses_lesson(self, longterm, model):
        """(d) Une 2ème campagne réutilise au moins une leçon."""
        # Lancer une 2ème campagne sur un scope similaire
        # Vérifier que le contexte initial contient une leçon
        # de la première campagne
        ...
```

## Carry-forwards

1. **Rapport réhydraté HORS du chemin du modèle** : le rapport est le seul
   endroit où `vault.rehydrate(allow_secret=True)` est utilisé pour l'humain.
   Il n'est JAMAIS passé au modèle.
2. **Kill-switch** : SIGINT → `vault.purge()` + `episodic.clear()`.
   Aucune valeur réelle ne survit à un arrêt.
3. **Campagne = un run** : un vault par campagne, purgé à la fin.
4. **Leçons candidates** : seuls les findings CONFIRMED ou EXPLOITED sont
   candidats à la distillation (les UNCONFIRMED sont trop faibles).
5. **Bannière** : "Usage autorisé uniquement" au lancement.

## Contraintes globales

- Python 3.12+
- `# SPDX-License-Identifier: Apache-2.0` en tête de chaque fichier
- Clean-room : aucune ligne copiée de DarkMoon ou PentAGI
- Test e2e marqué `@pytest.mark.e2e`, sauté sans lab
