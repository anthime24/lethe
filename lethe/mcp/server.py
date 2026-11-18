# SPDX-License-Identifier: Apache-2.0
"""Serveur MCP : seul point d'exécution des outils.

Flux pour chaque appel :
1. Modèle envoie un appel avec arguments en placeholders
2. Validation arguments contre la ToolDef
3. Contrôle d'exfiltration AUTORITAIRE (typé) :
   - Args TARGET dans le scope → OK
   - Args TARGET hors scope → rejeté (DEGRADE)
4. Construction commande + gateway.process_command(cmd, vault, scope)
5. Exécution via ExecutionGuard dans le conteneur
6. Re-tokenisation : gateway.sanitize_output(sortie, vault)
7. Retour : sortie tokenisée uniquement
"""

from __future__ import annotations

from collections.abc import Iterable

from lethe.gateway.gateway import CommandGateway, GatewayResult
from lethe.gateway.tokenizer import PLACEHOLDER_ANY_RE
from lethe.gateway.vault import PrivacyVault
from lethe.mcp.guard import CompletedRun, ExecutionGuard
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
        self._vault = vault
        self._scope = scope
        self._guard = guard or ExecutionGuard()
        self._gateway = gateway or CommandGateway()

    def run_tool(self, tool_name: str, args: dict[str, str]) -> dict:
        """Exécute un outil et retourne le résultat tokenisé.

        INVARIANT : la valeur de retour ne contient JAMAIS de valeur réelle.
        """
        # TODO: implémenter
        # 1. Valider tool_name dans TOOLS
        # 2. Valider args contre ToolDef
        # 3. check_exfiltration() → si erreurs, retourner error
        # 4. build_command() → commande en placeholders
        # 5. self._gateway.process_command(cmd, self._vault, self._scope)
        # 6. self._guard.run(shlex.split(gateway_result.command), ...)
        # 7. self._gateway.sanitize_output(stdout + stderr, self._vault)
        # 8. Retourner dict avec output, exit_code, timed_out, withheld, error
        raise NotImplementedError

    def build_command(self, tool_def: ToolDef, args: dict[str, str]) -> str:
        """Construit la commande shell à partir de la ToolDef et des args."""
        # TODO: implémenter
        # - tool_def.name comme commande de base
        # - Pour chaque arg dans tool_def.args :
        #   - Si flag non vide : ajouter "flag value"
        #   - Si positionnel : ajouter value
        # - Les valeurs restent en placeholders à ce stade
        raise NotImplementedError

    def check_exfiltration(
        self, tool_def: ToolDef, args: dict[str, str]
    ) -> list[str]:
        """Contrôle d'exfiltration autoritaire (typé).

        Retourne une liste d'erreurs (vide = OK).
        """
        # TODO: implémenter
        # Pour chaque arg TARGET :
        #   - Résoudre le placeholder via vault.rehydrate()
        #   - Extraire le host de la valeur
        #   - Vérifier que le host est dans self._scope
        #   - Si hors scope → ajouter une erreur
        raise NotImplementedError

    def list_tools(self) -> list[dict]:
        """Liste les outils disponibles au format MCP."""
        # TODO: implémenter
        # Retourner la liste des TOOLS avec name, description, parameters
        # au format JSON Schema (pour le modèle)
        raise NotImplementedError
