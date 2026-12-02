# SPDX-License-Identifier: AGPL-3.0-or-later
"""Orchestration multi-phases : la campagne enchaîne recon -> exploit.

La méthodologie décrit 4 phases mais la boucle n'en exécutait qu'une (``recon``), sans phase
d'exploitation distincte qui force le pivot vers sqlmap/nuclei. On enchaîne désormais deux rôles
(``web`` puis ``exploit``). Le graphe de faits persiste (l'exploit voit ce que la recon a trouvé) ;
chaque phase a son propre budget d'itérations ; la phase exploit est gardée sur un outil
d'exploitation (G2 généralisé par phase).
"""

from lethe.gateway.vault import PrivacyVault
from lethe.observability.observer import RecordingObserver
from lethe.orchestrator.loop import Orchestrator
from tests.orchestrator.test_loop_facts import _Mcp, _Response, _state


class _QueueModel:
    """Rejoue une file de _Response (texte ou tool_use) ; par défaut, PHASE_COMPLETE."""

    def __init__(self, responses):
        self._r = list(responses)

    def complete(self, messages, tools=None):
        return self._r.pop(0) if self._r else _Response(content="PHASE_COMPLETE")


def _tool(name, **args):
    return _Response(tool_use={"name": name, "args": args})


def _orch(responses, max_iter=10):
    orch = Orchestrator(_QueueModel(responses), _Mcp(), _state(max_iterations=max_iter),
                        vault=PrivacyVault("t"))
    obs = RecordingObserver()
    orch._observer = obs
    return orch, obs


def test_campaign_runs_recon_then_exploit():
    resp = [_tool("feroxbuster", url="URL_001"), _Response(content="PHASE_COMPLETE"),
            _tool("sqlmap", url="URL_001"), _Response(content="PHASE_COMPLETE")]
    orch, obs = _orch(resp)
    orch.run_campaign()
    phases = [e.phase for e in obs.events if e.kind == "phase_start"]
    assert phases == ["recon", "exploit"]


def test_exploit_phase_gated_on_exploitation_tool():
    # recon se clôt (ferox), puis exploit tente PHASE_COMPLETE sans outil d'exploitation -> refusé
    resp = [_tool("feroxbuster", url="URL_001"), _Response(content="PHASE_COMPLETE"),
            _Response(content="PHASE_COMPLETE")]
    orch, obs = _orch(resp, max_iter=4)
    orch.run_campaign()
    exploit_end = [e for e in obs.events if e.kind == "phase_end" and e.phase == "exploit"]
    assert exploit_end and exploit_end[0].data["reason"] == "max_iterations"


def test_exploit_phase_completes_after_exploitation_tool():
    resp = [_tool("feroxbuster", url="URL_001"), _Response(content="PHASE_COMPLETE"),
            _tool("nuclei", url="URL_001"), _Response(content="PHASE_COMPLETE")]
    orch, obs = _orch(resp, max_iter=6)
    orch.run_campaign()
    exploit_end = [e for e in obs.events if e.kind == "phase_end" and e.phase == "exploit"]
    assert exploit_end and exploit_end[0].data["reason"] == "phase_complete"


def test_iteration_budget_is_per_phase():
    # modèle qui ne conclut jamais utilement -> chaque phase épuise SON propre max_iter
    orch, obs = _orch([], max_iter=3)
    orch.run_campaign()
    ends = [e for e in obs.events if e.kind == "phase_end"]
    assert len(ends) == 2  # les deux phases ont tourné (exploit a bien reçu un budget)
    assert all(e.data["reason"] == "max_iterations" for e in ends)


def test_facts_persist_across_phases():
    resp = [_tool("feroxbuster", url="URL_001"),
            _Response(content='{"kind":"vuln","data":{"url":"URL_003"}}'),
            _Response(content="PHASE_COMPLETE")]
    orch, _ = _orch(resp, max_iter=6)
    orch.run_campaign()
    assert len(orch.graph.facts()) >= 1  # le fait de la recon survit jusqu'en phase exploit
