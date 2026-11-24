# SPDX-License-Identifier: Apache-2.0
"""Gestion du budget token et résumé de sorties d'outils."""

from __future__ import annotations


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
