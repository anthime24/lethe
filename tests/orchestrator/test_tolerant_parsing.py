# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parseur tolérant + fermeture de l'échappatoire ``unparsed_content``.

Les benchmarks montrent qu'un modèle au format d'appel légèrement différent (ex. qwen3-coder)
sort de la boucle en quelques secondes : son contenu n'est ni un appel parsable, ni un fact/finding
strict, ni STOP/PHASE_COMPLETE -> la phase se clôt (``unparsed_content``). Deux corrections :
(1) extraire le premier objet JSON équilibré même entouré de prose (facts/findings) ;
(2) un contenu non parsé ne termine plus la phase : on corrige et on continue (borné par max_iter).
"""

from lethe.gateway.vault import PrivacyVault
from lethe.observability.observer import RecordingObserver
from lethe.orchestrator.loop import Orchestrator
from tests.orchestrator.test_loop_facts import _Mcp, _Response, _state


class _Noop:
    def complete(self, messages, tools=None):
        return _Response(content="")


class _Queue:
    def __init__(self, responses):
        self._r = list(responses)

    def complete(self, messages, tools=None):
        return self._r.pop(0) if self._r else _Response(content="")


def _orch(model):
    orch = Orchestrator(model, _Mcp(), _state(max_iterations=3), vault=PrivacyVault("t"))
    orch.state.gate_satisfied = True  # ne pas gater : on teste la terminaison, pas le gating
    obs = RecordingObserver()
    orch._observer = obs
    return orch, obs


def test_parse_fact_tolerant_to_surrounding_prose():
    orch, _ = _orch(_Noop())
    draft = orch._parse_fact('Voici le fait : {"kind": "vuln", "data": {"url": "URL_003"}} fin.')
    assert draft == {"kind": "vuln", "data": {"url": "URL_003"}}


def test_parse_finding_tolerant_to_surrounding_prose():
    orch, _ = _orch(_Noop())
    f = orch._parse_finding('Résultat : {"title": "SQLi", "evidence": "req/resp"} voilà.')
    assert f is not None and f.title == "SQLi"


def test_unparsed_prose_does_not_end_phase():
    # prose pure (ni JSON, ni STOP/PHASE_COMPLETE) : ne clôt PAS, tourne jusqu'à max_iter
    model = _Queue([_Response(content="je réfléchis à voix haute sans rien faire")])
    orch, obs = _orch(model)
    orch.run_phase("web")
    end = [e for e in obs.events if e.kind == "phase_end"][0]
    assert end.data["reason"] == "max_iterations"  # et surtout PAS "unparsed_content"
