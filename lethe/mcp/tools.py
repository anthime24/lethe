# SPDX-License-Identifier: Apache-2.0
"""Outils MCP structurés : chaque outil a des arguments typés (destination vs data).

Le contrôle d'exfiltration AUTORITAIRE a lieu ici : chaque argument est
déclaré comme ``target`` (destination réseau) ou ``data`` (payload).
Le gateway shell (Phase A) est defense-in-depth ; les arguments typés
sont la GARANTIE vérifiable.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class ArgRole(str, Enum):
    """Rôle d'un argument d'outil."""

    TARGET = "target"
    DATA = "data"
    OPTION = "option"
    OUTPUT = "output"


@dataclass(frozen=True)
class ToolArg:
    """Déclaration d'un argument d'outil."""

    name: str
    role: ArgRole
    description: str
    required: bool = False
    flag: str = ""  # flag CLI (ex: "-u", "--url", ""), vide = positionnel


@dataclass(frozen=True)
class ToolDef:
    """Définition d'un outil structuré."""

    name: str
    description: str
    args: tuple[ToolArg, ...]
    needs_raw_socket: bool = False
    local: bool = False  # lecture locale (ex: KnowledgeBase) — court-circuite le pipeline exec


TOOLS: dict[str, ToolDef] = {}


def register_tool(tool: ToolDef) -> None:
    """Enregistre un outil dans le registre."""
    TOOLS[tool.name] = tool


def _register_web_tools() -> None:
    """Enregistre les outils web v1 (lethe-toolbox:dev)."""
    # TODO: déclarer chaque outil avec ses ToolArg
    # Exemples à implémenter :

    register_tool(ToolDef(
        name="nmap",
        description="Network scanner",
        args=(
            ToolArg("target", ArgRole.TARGET, "Host or CIDR to scan", required=True),
            ToolArg("flags", ArgRole.OPTION, "Additional nmap flags (e.g. -sV -p-)"),
        ),
    ))

    register_tool(ToolDef(
        name="nuclei",
        description="Vulnerability scanner with templates",
        args=(
            ToolArg("target", ArgRole.TARGET, "URL to scan", required=True),
            ToolArg("templates", ArgRole.OPTION, "Template tags or paths"),
            ToolArg("severity", ArgRole.OPTION, "Severity filter (critical,high,medium)"),
        ),
    ))

    register_tool(ToolDef(
        name="httpx",
        description="HTTP toolkit for probing",
        args=(
            ToolArg("target", ArgRole.TARGET, "URL or host to probe", required=True),
            ToolArg("flags", ArgRole.OPTION, "Additional flags"),
        ),
    ))

    register_tool(ToolDef(
        name="katana",
        description="Web crawler",
        args=(
            ToolArg("target", ArgRole.TARGET, "URL to crawl", required=True),
            ToolArg("depth", ArgRole.OPTION, "Crawl depth"),
        ),
    ))

    register_tool(ToolDef(
        name="subfinder",
        description="Subdomain discovery",
        args=(
            ToolArg("domain", ArgRole.TARGET, "Domain to enumerate", required=True),
        ),
    ))

    register_tool(ToolDef(
        name="ffuf",
        description="Web fuzzer",
        args=(
            ToolArg("url", ArgRole.TARGET, "URL with FUZZ keyword", required=True),
            ToolArg("wordlist", ArgRole.DATA, "Path to wordlist", required=True, flag="-w"),
            ToolArg("flags", ArgRole.OPTION, "Additional flags"),
        ),
    ))

    register_tool(ToolDef(
        name="sqlmap",
        description="SQL injection tool",
        args=(
            ToolArg("url", ArgRole.TARGET, "Target URL with parameter", required=True, flag="-u"),
            ToolArg("data", ArgRole.DATA, "POST data", flag="--data"),
            ToolArg("cookie", ArgRole.DATA, "Cookie string", flag="--cookie"),
            ToolArg("flags", ArgRole.OPTION, "Additional flags"),
        ),
    ))

    register_tool(ToolDef(
        name="whatweb",
        description="Web technology identifier",
        args=(
            ToolArg("target", ArgRole.TARGET, "URL to identify", required=True),
        ),
    ))

    register_tool(ToolDef(
        name="wafw00f",
        description="WAF detector",
        args=(
            ToolArg("target", ArgRole.TARGET, "URL to check", required=True),
        ),
    ))

    register_tool(ToolDef(
        name="feroxbuster",
        description="Content discovery tool",
        args=(
            ToolArg("url", ArgRole.TARGET, "Target URL", required=True, flag="-u"),
            ToolArg("wordlist", ArgRole.DATA, "Wordlist path", flag="-w"),
            ToolArg("flags", ArgRole.OPTION, "Additional flags"),
        ),
    ))

    register_tool(ToolDef(
        name="naabu",
        description="Port scanner",
        args=(
            ToolArg("host", ArgRole.TARGET, "Host to scan", required=True, flag="-host"),
            ToolArg("ports", ArgRole.OPTION, "Port range", flag="-p"),
        ),
        needs_raw_socket=True,
    ))

    # Outil local : interroge la KnowledgeBase hors-ligne (lecture pure, aucune commande
    # exécutée). ``local=True`` le route hors du pipeline exfiltration/gateway/guard.
    register_tool(ToolDef(
        name="kb_search",
        description="Search the offline KnowledgeBase of generic techniques by keyword",
        args=(
            ToolArg("query", ArgRole.DATA, "Keywords to search the knowledge base", required=True),
        ),
        local=True,
    ))


_register_web_tools()
