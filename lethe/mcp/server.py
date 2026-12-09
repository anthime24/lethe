# SPDX-License-Identifier: AGPL-3.0-or-later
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

import json
import shlex
from urllib.parse import urlparse

from lethe.gateway.gateway import CommandGateway
from lethe.gateway.tokenizer import PLACEHOLDER_ANY_RE
from lethe.gateway.vault import PrivacyVault
from lethe.mcp.guard import ExecutionGuard
from lethe.mcp.tools import TOOLS, ArgRole, ToolDef
from lethe.mcp.verdict import summarize
from lethe.memory.knowledge import KnowledgeBase

# Outils HTTP qui reçoivent la session authentifiée (cookie + en-têtes).
_HTTP_SESSION_TOOLS = frozenset({"sqlmap", "nuclei", "httpx", "katana", "ffuf"})

# Caractères par lesquels un suffixe collé à un placeholder de cible peut légitimement
# commencer : chemin (/), query (?), fragment (#) ou port (:). Tout le reste (ex. un nom
# d'hôte collé directement après le token) est refusé — il introduirait une destination.
_TARGET_SUFFIX_SEPARATORS = ("/", "?", "#", ":")


class McpServer:
    """Serveur MCP pour Léthé."""

    def __init__(
        self,
        vault: PrivacyVault,
        scope: list[str],
        guard: ExecutionGuard | None = None,
        gateway: CommandGateway | None = None,
        kb: KnowledgeBase | None = None,
        session: dict | None = None,
    ) -> None:
        self._vault = vault
        self._scope = scope
        # Session authentifiée (fournie par le scope) : placeholders de secrets vault, réhydratés
        # au bord d'exécution et ajoutés à ``argv`` pour les outils HTTP. Le modèle ne la voit jamais.
        self._session = session or {}
        # Guard construit paresseusement : un ExecutionGuard par défaut vérifie
        # l'image Docker dans son __init__. Le différer jusqu'à la première
        # exécution d'un outil non-local permet de construire une campagne
        # (préflight, refus, listing d'outils) sans Docker ; l'image n'est
        # requise que lorsqu'un outil l'utilise réellement.
        self._guard = guard
        self._gateway = gateway or CommandGateway()
        self._kb = kb

    def _ensure_guard(self) -> ExecutionGuard:
        if self._guard is None:
            self._guard = ExecutionGuard()
        return self._guard

    def _session_argv(self, tool_name: str) -> list[str]:
        """Flags de session (valeurs RÉELLES réhydratées) pour un outil HTTP ; ``[]`` sinon.

        sqlmap porte le cookie via ``--cookie`` ; les autres outils HTTP via un en-tête
        ``-H "Cookie: …"``. Les en-têtes supplémentaires passent par ``-H`` partout. Les valeurs
        réelles n'existent que dans l'``argv`` remis au conteneur, jamais côté modèle ni dans les logs."""
        if tool_name not in _HTTP_SESSION_TOOLS or not self._session:
            return []
        cookie_ph = self._session.get("cookie")
        cookie = self._vault.rehydrate(cookie_ph, allow_secret=True) if cookie_ph else None
        headers = {
            name: self._vault.rehydrate(ph, allow_secret=True)
            for name, ph in (self._session.get("headers") or {}).items()
        }
        out: list[str] = []
        if cookie:
            out += ["--cookie", cookie] if tool_name == "sqlmap" else ["-H", f"Cookie: {cookie}"]
        for name, value in headers.items():
            if value:
                out += ["-H", f"{name}: {value}"]
        return out

    def _rehydrate_target_prefix(self, value: str) -> str | None:
        """Réhydrate un placeholder de TÊTE suivi d'un suffixe de continuation, ou ``None``.

        ``URL_002/vulnerabilities/sqli/?id=1`` → ``http://host/vulnerabilities/sqli/?id=1``.
        Le token doit être au tout début ; le suffixe (s'il existe) doit commencer par un
        séparateur de chemin/port/query/fragment, sinon on refuse (un suffixe arbitraire
        collerait un nouvel hôte au token). L'hôte réel reste soumis au contrôle de scope."""
        match = PLACEHOLDER_ANY_RE.match(value)
        if match is None:
            return None
        suffix = value[match.end():]
        if suffix and suffix[0] not in _TARGET_SUFFIX_SEPARATORS:
            return None
        base = self._vault.rehydrate(match.group(0))
        if base is None:
            return None
        return base + suffix

    def check_exfiltration(
        self, tool_def: ToolDef, args: dict[str, str]
    ) -> list[str]:
        errors: list[str] = []
        for arg_def in tool_def.args:
            if arg_def.role != ArgRole.TARGET:
                continue
            if arg_def.name not in args:
                continue
            value = args[arg_def.name]
            resolved = self._vault.rehydrate(value)
            if resolved is None:
                # Le modèle recompose fréquemment une cible : <placeholder-URL/hôte> + un
                # chemin/port/query découvert en recon (ex. URL_002/vulnerabilities/sqli/?id=1).
                # On réhydrate le placeholder de TÊTE et on garde le suffixe, à condition qu'il
                # soit une continuation (chemin/port/query/fragment) — jamais un nouvel hôte.
                # Le contrôle de scope ci-dessous s'applique ensuite à l'hôte réel réhydraté,
                # donc un suffixe ne peut pas servir à sortir du scope.
                resolved = self._rehydrate_target_prefix(value)
                if resolved is None:
                    errors.append(f"Unknown placeholder: {value}")
                    continue
            if "://" in resolved:
                host = urlparse(resolved).hostname or resolved
            else:
                host = resolved.split("/")[0].split(":")[0]
            if host not in self._scope:
                errors.append(f"Target {host} is out of scope")
        return errors

    def build_command(self, tool_def: ToolDef, args: dict[str, str]) -> str:
        parts = [tool_def.name]
        for arg_def in tool_def.args:
            if not arg_def.model_visible:
                # Argument caché du modèle (ex: wordlist) : toujours la constante serveur, jamais
                # une valeur du modèle — il ne connaît pas le système de fichiers du conteneur.
                value = arg_def.default
                if not value:
                    continue
            elif arg_def.name in args:
                value = args[arg_def.name]
            elif arg_def.default:
                value = arg_def.default
            else:
                continue
            if arg_def.flag:
                parts.append(arg_def.flag)
            parts.append(value)
        return " ".join(parts)

    def run_tool(self, tool_name: str, args: dict[str, str]) -> dict:
        tool_def = TOOLS.get(tool_name)
        if tool_def is None:
            return {"output": "", "exit_code": -1, "timed_out": False,
                    "withheld": [], "error": f"Unknown tool: {tool_name}"}

        # Outil local (lecture pure, ex: KnowledgeBase) : court-circuite TOUT le pipeline
        # exec (exfiltration/gateway/guard) — aucune commande n'est jamais exécutée.
        if tool_def.local:
            return self._run_local(tool_def, args)

        errors = self.check_exfiltration(tool_def, args)
        if errors:
            return {"output": "", "exit_code": -1, "timed_out": False,
                    "withheld": [], "error": "; ".join(errors)}

        cmd = self.build_command(tool_def, args)
        gw_result = self._gateway.process_command(cmd, self._vault, self._scope)

        if gw_result.blocked:
            return {"output": "", "exit_code": -1, "timed_out": False,
                    "withheld": gw_result.withheld,
                    "error": "Command blocked by gateway"}

        argv = shlex.split(gw_result.command)
        argv += self._session_argv(tool_name)
        completed = self._ensure_guard().run(
            argv,
            needs_raw_socket=tool_def.needs_raw_socket,
        )

        raw_output = completed.stdout
        if completed.stderr:
            raw_output += "\n" + completed.stderr
        sanitized = self._gateway.sanitize_output(raw_output, self._vault)

        # Verdict (Mur B) : remonter la conclusion en tête, pour que le modèle ET l'extrait
        # d'événement (tronqué) la voient, et permettre l'auto-report. Calculé APRÈS sanitisation.
        verdict = summarize(tool_name, sanitized)
        output = sanitized
        if verdict.summary:
            output = (
                f"=== VERDICT ({tool_name}) ===\n{verdict.summary}\n"
                f"=== SORTIE ===\n{sanitized}"
            )

        return {
            "output": output,
            "exit_code": completed.exit_code,
            "timed_out": completed.timed_out,
            "withheld": gw_result.withheld,
            "error": None,
            "verdict": {
                "confirmed": verdict.confirmed,
                "summary": verdict.summary,
                "severity": verdict.severity,
            },
        }

    def _run_local(self, tool_def: ToolDef, args: dict[str, str]) -> dict:
        """Exécute un outil local (lecture KnowledgeBase) sans toucher au pipeline exec.

        Retourne la forme standard du dict résultat. Si aucune KB n'est câblée, renvoie une
        erreur franche plutôt que de planter.
        """
        if self._kb is None:
            return {"output": "", "exit_code": -1, "timed_out": False,
                    "withheld": [], "error": "KnowledgeBase not available"}
        hits = self._kb.search(args.get("query", ""))
        return {
            "output": json.dumps(hits, ensure_ascii=False),
            "exit_code": 0,
            "timed_out": False,
            "withheld": [],
            "error": None,
        }

    def list_tools(self) -> list[dict]:
        result = []
        for tool in TOOLS.values():
            properties = {}
            required = []
            for arg in tool.args:
                if not arg.model_visible:
                    continue  # argument injecté côté serveur, non exposé au modèle
                properties[arg.name] = {
                    "type": "string",
                    "description": arg.description,
                }
                if arg.required:
                    required.append(arg.name)
            result.append({
                "name": tool.name,
                "description": tool.description,
                "parameters": {
                    "type": "object",
                    "properties": properties,
                    "required": required,
                },
            })
        return result
