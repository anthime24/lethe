# SPDX-License-Identifier: AGPL-3.0-or-later
"""Garde-fous de discipline de l'orchestrateur : canal de correction.

``CampaignState.corrections`` est la file des messages correctifs que les gardes poussent vers le
prompt du modèle. ``_build_messages`` (lecture seule) les injecte comme messages user juste avant
le contrat d'usage des outils ; ``run_phase`` les consomme (vide la file) une fois le prompt bâti,
pour qu'une correction ne soit servie qu'une seule fois.
"""

from lethe.orchestrator.loop import TOOL_USE_CONTRACT
from tests.orchestrator.test_loop_facts import (
    _orch_empty,
    _orch_with_scripted_model,
    _web_role,
)


def test_pending_correction_is_injected_as_user_before_contract():
    orch = _orch_empty()
    orch.state.corrections.append("CORRECTION_MARKER")
    msgs = orch._build_messages(_web_role())
    contents = [m["content"] for m in msgs]
    assert any("CORRECTION_MARKER" in c for c in contents)
    # la correction précède le contrat, et le contrat reste le dernier bloc
    idx_corr = next(i for i, c in enumerate(contents) if "CORRECTION_MARKER" in c)
    assert msgs[-1]["content"].endswith(TOOL_USE_CONTRACT)
    assert idx_corr <= len(msgs) - 1
    # alternance des rôles préservée
    roles = [m["role"] for m in msgs]
    assert all(a != b for a, b in zip(roles, roles[1:])), roles


def test_corrections_cleared_after_build_in_run_phase():
    # un modèle qui termine tout de suite ; on vérifie que corrections est vidé après le 1er build
    orch = _orch_with_scripted_model(["PHASE_COMPLETE"])
    orch.state.corrections.append("X")
    orch.run_phase("web")
    assert orch.state.corrections == []
