# Tâche 5 — Serveur MCP + Execution Guard

## Contexte

Le modèle local (Qwen2.5-Coder-32B) communique avec les outils via un
**serveur MCP** (Model Context Protocol). Ce serveur est le **seul point
d'exécution** : aucun shell brut n'est exposé au modèle. Chaque appel
d'outil passe par le Privacy Gateway (Phase A, déjà implémenté) :
tokenise l'entrée, réhydrate juste avant l'exécution, re-tokenise la
sortie.

Les outils tournent dans le conteneur Docker `lethe-toolbox:dev`
(Tâche 4, déjà construit).

## Fichiers à créer

```
lethe/mcp/__init__.py      # SPDX header
lethe/mcp/server.py        # Serveur MCP principal
lethe/mcp/tools.py         # Déclarations d'outils structurés
lethe/mcp/guard.py         # ExecutionGuard (conteneur isolé)
tests/mcp/test_server.py   # Tests
```

## Dépendances existantes (NE PAS MODIFIER)

```python
# lethe/gateway/vault.py
class Category(str, Enum):
    IP_PRIVATE = "IP_PRIVATE"
    IP_PUBLIC = "IP_PUBLIC"
    HOST_INTERNAL = "HOST_INTERNAL"
    DOMAIN = "DOMAIN"
    URL = "URL"
    EMAIL = "EMAIL"
    PATH = "PATH"
    USER = "USER"
    CRED = "CRED"

class PrivacyVault:
    def __init__(self, session_id: str, ttl_seconds: int = 86400) -> None: ...
    def register(self, value: str, category: Category) -> str: ...
    def rehydrate(self, placeholder: str, allow_secret: bool = False) -> str | None: ...
    def category_of(self, placeholder: str) -> Category | None: ...
    def is_expired(self) -> bool: ...
    def purge(self) -> None: ...
    def fingerprint(self, value: str) -> str: ...
    def known_fingerprints(self) -> set[str]: ...

# lethe/gateway/tokenizer.py
PLACEHOLDER_RE: re.Pattern[str]      # word-boundary placeholders
PLACEHOLDER_ANY_RE: re.Pattern[str]  # sans boundary (collés inclus)
def tokenize(text: str, vault: PrivacyVault) -> str: ...
def register_credentials(text: str, vault: PrivacyVault) -> str: ...
def find_placeholders(text: str) -> list[str]: ...
def detect(text: str) -> list[Detection]: ...

# lethe/gateway/gateway.py
class GatewayPolicy(str, Enum):
    DEGRADE = "degrade"
    BLOCK = "block"

@dataclass
class GatewayResult:
    command: str          # commande avec valeurs réelles (JAMAIS loggée/renvoyée au modèle)
    rehydrated: list[str] # placeholders réhydratés
    withheld: list[str]   # placeholders retenus (exfiltration risk)
    notes: list[str]
    blocked: bool = False

class CommandGateway:
    def process_command(
        self, command: str, vault: PrivacyVault,
        scope: Iterable[str] | None = None
    ) -> GatewayResult: ...

    def sanitize_output(self, output: str, vault: PrivacyVault) -> str: ...
```

## Interfaces à implémenter

### `lethe/mcp/guard.py` — ExecutionGuard

```python
# SPDX-License-Identifier: Apache-2.0
"""Execution guard : exécute un outil dans le conteneur isolé lethe-toolbox:dev."""

from dataclasses import dataclass

@dataclass(frozen=True)
class CompletedRun:
    """Résultat d'une exécution dans le conteneur."""
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_seconds: float

class ExecutionGuard:
    """Lance des commandes dans le conteneur Docker `lethe-toolbox:dev`.

    Contraintes :
    - Image : `lethe-toolbox:dev` (déjà construite, Tâche 4)
    - Utilisateur par défaut : uid 10001 (non-root)
    - Pour les scans raw-socket (nmap -sS, naabu SYN) : --user 0 --cap-add NET_RAW
    - Bornes de ressources : timeout, mémoire max
    - Réseau : restreint au scope de la campagne (v1 : --network host ou bridge
      avec accès au lab uniquement ; PAS --network none car les outils doivent
      atteindre la cible)
    - Un seul run à la fois par guard (sérialisé)
    """

    def __init__(
        self,
        image: str = "lethe-toolbox:dev",
        default_timeout_s: int = 300,
        default_mem_mb: int = 2048,
    ) -> None: ...

    def run(
        self,
        argv: list[str],
        timeout_s: int | None = None,
        mem_mb: int | None = None,
        network: str = "host",
        needs_raw_socket: bool = False,
    ) -> CompletedRun:
        """Exécute argv dans le conteneur.

        - timeout_s : durée max en secondes (None = default_timeout_s)
        - mem_mb : mémoire max en Mo (None = default_mem_mb)
        - network : mode réseau Docker
        - needs_raw_socket : si True, lance en root avec NET_RAW

        Retourne CompletedRun. Si timeout dépassé : timed_out=True,
        stdout/stderr = ce qui a été capturé, exit_code = -1.
        Ne lève JAMAIS d'exception pour un exit_code != 0.
        Lève RuntimeError si l'image n'existe pas ou si Docker est indisponible.
        """
        ...
```

### `lethe/mcp/tools.py` — Déclarations d'outils structurés

```python
# SPDX-License-Identifier: Apache-2.0
"""Outils MCP structurés : chaque outil a des arguments typés (destination vs data).

C'est ICI que le contrôle d'exfiltration AUTORITAIRE a lieu : chaque argument
est déclaré comme 'target' (destination réseau) ou 'data' (payload).
Le gateway shell (Phase A) est best-effort defense-in-depth ;
les arguments typés ici sont la GARANTIE vérifiable.
"""

from dataclasses import dataclass
from enum import Enum

class ArgRole(str, Enum):
    """Rôle d'un argument d'outil : distingue destination et donnée."""
    TARGET = "target"    # destination réseau (host, URL cible)
    DATA = "data"        # payload, header, body, fichier
    OPTION = "option"    # flag/option sans valeur sensible
    OUTPUT = "output"    # chemin de sortie

@dataclass(frozen=True)
class ToolArg:
    """Déclaration d'un argument d'outil."""
    name: str
    role: ArgRole
    description: str
    required: bool = False

@dataclass(frozen=True)
class ToolDef:
    """Définition d'un outil structuré."""
    name: str
    description: str
    args: tuple[ToolArg, ...]
    needs_raw_socket: bool = False  # nmap -sS, naabu SYN

# Registre des outils web v1
TOOLS: dict[str, ToolDef] = {}

def register_tool(tool: ToolDef) -> None:
    """Enregistre un outil dans le registre."""
    TOOLS[tool.name] = tool

# Exemples d'outils à déclarer (la liste complète doit couvrir
# tous les outils de lethe-toolbox:dev) :
#
# - nmap: target=host/CIDR, data=none, options=flags
# - nuclei: target=URL, data=none, options=templates/severity
# - httpx: target=URL/host-list, data=none
# - katana: target=URL
# - subfinder: target=domain
# - ffuf: target=URL (avec FUZZ), data=wordlist path
# - sqlmap: target=URL, data=post-data/cookie
# - whatweb: target=URL
# - wafw00f: target=URL
# - feroxbuster: target=URL, data=wordlist
# - naabu: target=host, needs_raw_socket=True (pour SYN scan)
#
# Chaque outil = un ToolDef avec ses ToolArg.
# Le serveur MCP (server.py) utilise ces déclarations pour :
# 1. Exposer les outils au modèle via le protocole MCP
# 2. Valider les arguments
# 3. Construire la ligne de commande
# 4. Appliquer le contrôle d'exfiltration typé
```

### `lethe/mcp/server.py` — Serveur MCP

```python
# SPDX-License-Identifier: Apache-2.0
"""Serveur MCP : seul point d'exécution des outils.

Flux pour chaque appel d'outil :
1. Le modèle envoie un appel d'outil avec des arguments en forme placeholder
2. Le serveur valide les arguments contre la ToolDef
3. EXFILTRATION CHECK (autoritaire, typé) :
   - Les arguments TARGET doivent être dans le scope de la campagne
   - Les arguments DATA ne sont JAMAIS envoyés à une destination hors scope
   - Un argument TARGET hors scope → tool call rejeté (DEGRADE: message d'erreur,
     pas de crash)
4. Construction de la commande shell à partir des arguments typés
5. Passage par le gateway : process_command(cmd, vault, scope) → réhydrate
6. Exécution via ExecutionGuard dans le conteneur
7. Re-tokenisation de la sortie : sanitize_output(output, vault)
8. Retour au modèle : sortie tokenisée uniquement
"""

from lethe.gateway.gateway import CommandGateway
from lethe.gateway.vault import PrivacyVault
from lethe.mcp.guard import ExecutionGuard
from lethe.mcp.tools import TOOLS, ArgRole, ToolDef

class McpServer:
    """Serveur MCP pour Léthé.

    Un vault par session (= campagne). Le scope est fourni par le campaign
    manager (Tâche 12).
    """

    def __init__(
        self,
        vault: PrivacyVault,
        scope: list[str],
        guard: ExecutionGuard | None = None,
        gateway: CommandGateway | None = None,
    ) -> None:
        """
        vault: le vault de la campagne en cours
        scope: liste de cibles autorisées (hosts, IPs, CIDRs, placeholders)
        guard: ExecutionGuard (créé par défaut si None)
        gateway: CommandGateway (créé par défaut si None)
        """
        ...

    def run_tool(self, tool_name: str, args: dict[str, str]) -> dict:
        """Exécute un outil et retourne le résultat tokenisé.

        Retourne un dict avec :
        - "output": str — sortie tokenisée (placeholders uniquement)
        - "exit_code": int
        - "timed_out": bool
        - "withheld": list[str] — placeholders retenus par exfil control
        - "error": str | None — message d'erreur si rejeté

        Flux :
        1. Valider tool_name existe dans TOOLS
        2. Valider les args contre la ToolDef
        3. Contrôle d'exfiltration typé :
           - Pour chaque arg avec role=TARGET : vérifier que la valeur
             (après résolution du placeholder) est dans scope
           - Si hors scope → retourner error, ne pas exécuter
        4. Construire la commande : tool_name + args ordonnés
        5. gateway.process_command(cmd, vault, scope)
        6. guard.run(argv, ...)
        7. gateway.sanitize_output(stdout + stderr, vault)
        8. Retourner la sortie tokenisée

        INVARIANT : la valeur de retour ne contient JAMAIS de valeur réelle.
        """
        ...

    def build_command(self, tool_def: ToolDef, args: dict[str, str]) -> str:
        """Construit la commande shell à partir de la ToolDef et des args.

        Les arguments sont placés dans l'ordre de la ToolDef.
        Les valeurs sont passées telles quelles (en placeholders).
        """
        ...

    def check_exfiltration(
        self, tool_def: ToolDef, args: dict[str, str]
    ) -> list[str]:
        """Vérifie le contrôle d'exfiltration typé.

        Retourne une liste d'erreurs (vide = OK).
        Pour chaque argument TARGET :
        - Résoudre le placeholder via vault.rehydrate()
        - Vérifier que la valeur réelle est dans le scope
        - Si placeholder inconnu ou hors scope → erreur
        """
        ...

    def list_tools(self) -> list[dict]:
        """Liste les outils disponibles au format MCP (pour le modèle)."""
        ...
```

## Carry-forwards (décisions des phases précédentes)

1. **Scope obligatoire** : `process_command(cmd, vault, scope)` — sans scope,
   seul le loopback est autorisé. Le scope vient de la campagne.
2. **allow_secret** : `vault.rehydrate(ph, allow_secret=True)` UNIQUEMENT dans
   le chemin d'exécution (jamais pour les logs/retour modèle). Les CRED
   retournent None sans allow_secret.
3. **Exfiltration autoritaire** : les arguments typés (TARGET vs DATA) sont la
   GARANTIE. Le gateway shell (process_command) est defense-in-depth.
4. **Raw socket** : nmap -sS, naabu SYN → `--user 0 --cap-add NET_RAW`.
   Les connect scans marchent en non-root.
5. **PLACEHOLDER_ANY_RE** : utiliser pour la réhydratation (pas PLACEHOLDER_RE
   qui rate les placeholders collés comme `-pCRED_001`).
6. **DEGRADE never blocks** : en cas d'ambiguïté, la commande tourne mais les
   valeurs sensibles restent tokenisées.

## Contraintes globales

- Python 3.12+
- `# SPDX-License-Identifier: Apache-2.0` en tête de chaque fichier
- Clean-room : aucune ligne copiée de DarkMoon (GPLv3) ou PentAGI (AGPL)
- Dépendances : `mcp>=1.2`, `docker>=7.1`, les modules `lethe.gateway.*`
- Tests : pytest, marqueur `@pytest.mark.docker` si Docker requis
