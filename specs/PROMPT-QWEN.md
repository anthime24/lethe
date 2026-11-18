# Instructions pour le modèle local (Qwen2.5-Coder-32B)

Tu dois implémenter les parties marquées `# TODO` dans les fichiers Python
du projet Léthé. C'est une plateforme de pentest autonome souveraine.

## Règles ABSOLUES

1. **SPDX** : chaque fichier commence par `# SPDX-License-Identifier: Apache-2.0`
2. **Clean-room** : AUCUNE ligne copiée de DarkMoon (GPLv3) ou PentAGI (AGPL)
3. **Python 3.12+** : utilise les types modernes (`str | None`, `list[str]`)
4. **Invariant de sécurité** : aucune valeur réelle (IP, host, secret) ne doit
   jamais être retournée au modèle ni écrite dans les logs/mémoire
5. **Tests** : les tests dans `tests/` doivent passer après implémentation

## Ordre d'implémentation

### 1. Tâche 5 — Serveur MCP (`lethe/mcp/`)

Lis le spec dans `specs/TASK5-mcp-server-spec.md` puis implémente :

1. `lethe/mcp/guard.py` — Remplace le `raise NotImplementedError` par
   l'implémentation Docker (utilise `docker` SDK Python). Le conteneur
   `lethe-toolbox:dev` existe déjà.

2. `lethe/mcp/server.py` — Implémente les 4 méthodes TODO :
   - `run_tool` : le flux complet (validation → exfil check → build → gateway → guard → sanitize)
   - `build_command` : construit la commande shell depuis la ToolDef
   - `check_exfiltration` : vérifie que les TARGET sont dans le scope
   - `list_tools` : retourne les outils au format JSON Schema

3. Les tests sont dans `tests/mcp/test_server.py`. Lance :
   ```bash
   pytest tests/mcp/test_server.py -v -k "not docker"
   ```

### 2. Tâche 7 — Orchestrateur (`lethe/orchestrator/`)

Lis `specs/TASK7-orchestrator-spec.md` puis implémente :

1. `lethe/orchestrator/qualifier.py` — La fonction `qualify()` avec
   les rétrogradations et plafonds de sévérité

2. `lethe/orchestrator/roles.py` — `load_role()` qui parse le YAML
   frontmatter de `methodologies/web.md`

3. `lethe/orchestrator/loop.py` — `run_phase()` et `run_campaign()` :
   la boucle modèle ↔ MCP

4. Tests : `pytest tests/orchestrator/ -v`

### 3. Tâche 12 — Campagne E2E (`lethe/campaign.py`, `lethe/report.py`, `lethe/cli.py`)

Lis `specs/TASK12-campaign-e2e-spec.md` puis crée ces 3 fichiers.
Ce sont des assemblages des briques précédentes.

## Architecture existante (ne pas modifier)

```
lethe/gateway/vault.py       ← Vault éphémère (chiffré RAM, HMAC, TTL)
lethe/gateway/tokenizer.py   ← Détecteurs + tokenize/register_credentials
lethe/gateway/gateway.py     ← CommandGateway (réhydratation, re-tokenisation)
toolbox/Dockerfile            ← Image lethe-toolbox:dev
```

## Comment tester

```bash
# Tests unitaires (sans Docker)
pytest tests/mcp/test_server.py -v -k "not docker"
pytest tests/orchestrator/ -v

# Tests avec Docker
pytest tests/mcp/test_server.py -v -m docker

# Tous les tests
pytest tests/ -v
```

## Dépendances disponibles

```
cryptography>=43, psycopg[binary]>=3.2, pgvector>=0.3,
docker>=7.1, httpx>=0.27, mcp>=1.2
pytest>=8.3, ruff>=0.7, pyright>=1.1
```
