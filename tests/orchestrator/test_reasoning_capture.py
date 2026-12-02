# SPDX-License-Identifier: AGPL-3.0-or-later
"""Capture du raisonnement du modèle, émis comme événement ``reasoning`` à chaque tour.

Deux canaux selon les modèles : un champ séparé ``reasoning`` (ex. qwen3.5 via Ollama) ou des blocs
``<think>...</think>`` dans le contenu (ex. Foundation-Sec, que la boucle strip déjà). La boucle
capte l'un ou l'autre et l'émet (il passe par la redaction). Un modèle sans raisonnement n'émet
rien : le journal se dégrade proprement.
"""

from lethe.gateway.vault import PrivacyVault
from lethe.observability.observer import RecordingObserver
from lethe.orchestrator.loop import Orchestrator
from tests.orchestrator.test_loop_facts import _Mcp, _Response, _state


class _Model:
    def __init__(self, responses):
        self._responses = list(responses)

    def complete(self, messages, tools=None):
        return self._responses.pop(0) if self._responses else _Response(stop_reason="stop")


def _orch(responses):
    orch = Orchestrator(_Model(responses), _Mcp(), _state(), vault=PrivacyVault("t"))
    orch.state.content_discovery_done = True  # ne pas gater la clôture
    obs = RecordingObserver()
    orch._observer = obs
    return orch, obs


def test_reasoning_field_is_emitted_as_event():
    resp = _Response(content="PHASE_COMPLETE")
    resp.reasoning = "je commence par identifier la techno"
    orch, obs = _orch([resp])
    orch.run_phase("web")
    reasoning_events = [e for e in obs.events if e.kind == "reasoning"]
    assert len(reasoning_events) == 1
    assert "identifier la techno" in reasoning_events[0].data["text"]


def test_think_block_in_content_is_captured_as_reasoning():
    # modèle sans champ reasoning mais avec <think> dans le contenu
    resp = _Response(content="<think>je vais scanner d'abord</think>PHASE_COMPLETE")
    orch, obs = _orch([resp])
    orch.run_phase("web")
    reasoning_events = [e for e in obs.events if e.kind == "reasoning"]
    assert len(reasoning_events) == 1
    assert "scanner d'abord" in reasoning_events[0].data["text"]


def test_no_reasoning_emits_no_reasoning_event():
    # modèle « simple » : ni champ reasoning, ni <think>
    resp = _Response(content="PHASE_COMPLETE")
    orch, obs = _orch([resp])
    orch.run_phase("web")
    assert not any(e.kind == "reasoning" for e in obs.events)
