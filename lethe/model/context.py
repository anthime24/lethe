# SPDX-License-Identifier: Apache-2.0
"""Gestion du budget token et résumé de sorties d'outils."""

from __future__ import annotations

import json
from typing import Any

from lethe.orchestrator.roles import load_role


class ContextBudgetError(RuntimeError):
    """Le contexte requis dépasse ``num_ctx`` : la campagne refuse de démarrer."""


def estimate_tokens(text: str) -> int:
    """Estimation grossière : ~4 chars par token."""
    return max(1, len(text) // 4)


def truncate_output(text: str, budget_tokens: int) -> str:
    """Tronque une sortie d'outil pour tenir dans le budget."""
    current = estimate_tokens(text)
    if current <= budget_tokens:
        return text
    char_budget = budget_tokens * 4
    half = char_budget // 2
    return (
        text[:half]
        + f"\n\n[... truncated {current - budget_tokens} tokens ...]\n\n"
        + text[-half:]
    )


def summarize_tool_output(
    text: str,
    budget_tokens: int,
    model: object | None = None,
) -> str:
    """Résume une sortie d'outil pour le contexte du modèle.

    Si un modèle est fourni et que le texte dépasse le budget,
    demande au modèle de résumer. Sinon, tronque.
    """
    current = estimate_tokens(text)
    if current <= budget_tokens:
        return text

    if model is not None and hasattr(model, "complete"):
        try:
            resp = model.complete(
                messages=[
                    {"role": "system", "content": "Summarize this tool output concisely, keeping all IPs, URLs, ports, and findings. Use placeholders as-is."},
                    {"role": "user", "content": truncate_output(text, budget_tokens * 2)},
                ],
            )
            summary = resp.content
            if summary and estimate_tokens(summary) <= budget_tokens:
                return summary
        except Exception:
            pass

    return truncate_output(text, budget_tokens)


def required_context_tokens(
    system_prompt: str,
    tool_schemas: list[dict],
    *,
    result_turns: int = 10,
    per_turn_tokens: int = 1200,
    graph_kb_margin_tokens: int = 2000,
    completion_tokens: int = 4096,
) -> int:
    """Tokens minimaux à garder dans la fenêtre : prompt + outils + tours de résultats + marge + complétion.

    Calé sur la boucle réelle (orchestrator/loop.py) : 10 derniers tours, sortie d'outil coupée à
    4000 caractères (~1000 tokens) + petit JSON d'appel (~1200 tokens/tour). Le budget de complétion
    (``max_tokens``) compte aussi dans ``num_ctx``.
    """
    return (
        estimate_tokens(system_prompt)
        + estimate_tokens(json.dumps(tool_schemas))
        + result_turns * per_turn_tokens
        + graph_kb_margin_tokens
        + completion_tokens
    )


def check_context_budget(required: int, num_ctx: int) -> None:
    """Refuse franchement si ``required`` ne tient pas dans ``num_ctx``."""
    if required > num_ctx:
        raise ContextBudgetError(
            f"num_ctx trop petit : requis {required} tokens, disponible {num_ctx} "
            "— augmentez num_ctx ou réduisez le prompt/les outils."
        )


def preflight_context(model: Any, mcp: Any, role_name: str = "web") -> int:
    """Mesure le contexte requis par le rôle + les outils MCP et le confronte à ``model.num_ctx``.

    Retourne le nombre de tokens requis ; lève ``ContextBudgetError`` s'il ne tient pas.
    """
    role = load_role(role_name)
    system_prompt = f"{role.system_prompt}\n\n{role.methodology}"
    required = required_context_tokens(
        system_prompt,
        mcp.list_tools(),
        completion_tokens=getattr(model, "max_tokens", 4096),
    )
    check_context_budget(required, model.num_ctx)
    return required
