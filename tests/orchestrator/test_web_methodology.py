# SPDX-License-Identifier: AGPL-3.0-or-later
"""La méthodologie web oriente le modèle vers les OUTILS de reporting, pas vers du JSON en contenu.

Le journal a montré qu'un modèle agentique « pense » qu'il doit enregistrer mais n'agit pas, car le
prompt lui demandait d'émettre du JSON (canal contenu) alors qu'il pilote par le canal d'outils.
Le prompt doit pointer vers record_fact / report_finding, et convertir l'intention en action.
"""

from lethe.orchestrator.roles import load_role


def test_web_prompt_points_to_reporting_tools():
    p = load_role("web").full_prompt
    assert "record_fact" in p
    assert "report_finding" in p


def test_web_prompt_has_intent_to_action_rule():
    p = load_role("web").full_prompt.lower()
    # « si tu penses à enregistrer → appelle l'outil maintenant »
    assert "règle d'action" in p or "appelle l'outil" in p


def test_web_prompt_no_longer_instructs_bare_json_reporting():
    p = load_role("web").full_prompt
    # plus d'instruction à émettre le finding/fact comme JSON en contenu
    assert '{"title"' not in p
    assert '{"kind"' not in p
