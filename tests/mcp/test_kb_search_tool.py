# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tests de l'outil MCP ``kb_search`` : lecture locale de la KnowledgeBase hors guard.

Propriété de sécurité critique (Review-Focus #3) : un outil ``local`` court-circuite
tout le pipeline exec (exfiltration/gateway/guard) — mais SEULEMENT les outils locaux ;
un outil non-local passe toujours par le contrôle d'exfiltration et le guard.
"""

import json

import pytest

from lethe.gateway.vault import PrivacyVault
from lethe.mcp.server import McpServer
from lethe.memory.knowledge import KnowledgeBase


class _Exploded(RuntimeError):
    """Levée si le pipeline exec est touché alors qu'il ne devrait pas l'être."""


def _exploding_guard():
    """Un guard/gateway double qui explose dès qu'on l'invoque."""

    class _Boom:
        def run(self, *args, **kwargs):
            raise _Exploded("guard.run must not be called for a local tool")

        def process_command(self, *args, **kwargs):
            raise _Exploded("gateway.process_command must not be called for a local tool")

        def sanitize_output(self, *args, **kwargs):
            raise _Exploded("gateway.sanitize_output must not be called for a local tool")

    return _Boom()


def test_kb_search_local_bypasses_guard():  # Review Focus #3
    kb = KnowledgeBase(KnowledgeBase.default_root())
    srv = McpServer(vault=PrivacyVault("t"), scope=[], guard=_exploding_guard(), kb=kb)
    out = srv.run_tool("kb_search", {"query": "sql injection"})
    assert out["error"] is None and out["exit_code"] == 0  # guard never ran
    # et on obtient réellement des hits de la KB
    hits = json.loads(out["output"])
    assert isinstance(hits, list) and hits


def test_non_local_tool_still_hits_pipeline():  # Review Focus #3 (the "only it" half)
    srv = McpServer(vault=PrivacyVault("t"), scope=["in.scope"], guard=_exploding_guard())
    out = srv.run_tool("nmap", {"target": "UNKNOWN_PLACEHOLDER"})
    assert out["error"]  # exfiltration/guard rejected it


def test_kb_search_listed_in_tools():
    srv = McpServer(vault=PrivacyVault("t"), scope=[], kb=KnowledgeBase(KnowledgeBase.default_root()))
    assert any(t["name"] == "kb_search" for t in srv.list_tools())


def test_kb_search_without_kb_returns_clear_error():
    srv = McpServer(vault=PrivacyVault("t"), scope=[], guard=_exploding_guard())
    out = srv.run_tool("kb_search", {"query": "sql injection"})
    assert out["error"]  # pas de KB câblée → erreur franche, pas de crash
    assert out["exit_code"] != 0
