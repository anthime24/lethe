# SPDX-License-Identifier: Apache-2.0
"""Tests du préflight de budget de contexte (num_ctx)."""

import json

import httpx
import pytest

from lethe.campaign import Scope, run_campaign
from lethe.model.client import ModelClient
from lethe.model.context import (
    ContextBudgetError,
    check_context_budget,
    required_context_tokens,
)


def test_required_tokens_grows_with_turns():
    base = required_context_tokens("sys prompt", [{"name": "nmap"}], result_turns=2)
    more = required_context_tokens("sys prompt", [{"name": "nmap"}], result_turns=6)
    assert more > base


def test_required_tokens_includes_completion_budget():
    small = required_context_tokens("sys", [], completion_tokens=1024)
    large = required_context_tokens("sys", [], completion_tokens=4096)
    assert large - small == 4096 - 1024


def test_check_budget_passes_when_fits():
    check_context_budget(required=5000, num_ctx=8192)  # no raise


def test_check_budget_passes_at_exact_boundary():
    check_context_budget(required=8192, num_ctx=8192)  # required == num_ctx must not raise


def test_check_budget_refuses_and_names_numbers():
    with pytest.raises(ContextBudgetError) as e:
        check_context_budget(required=20000, num_ctx=4096)
    assert "20000" in str(e.value) and "4096" in str(e.value)


def test_num_ctx_smaller_than_system_prompt_refuses():
    huge = "x" * 40000  # ~10000 tokens, prompt alone
    req = required_context_tokens(huge, [], result_turns=0, graph_kb_margin_tokens=0)
    with pytest.raises(ContextBudgetError):
        check_context_budget(req, num_ctx=4096)


def test_model_client_exposes_num_ctx():
    assert ModelClient(num_ctx=16384).num_ctx == 16384


def test_model_client_sends_num_ctx_in_payload():
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(json.loads(request.content))
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]}
        )

    client = ModelClient(num_ctx=16384)
    client._client = httpx.Client(
        base_url="http://test/v1", transport=httpx.MockTransport(handler)
    )
    client.complete([{"role": "user", "content": "hi"}])
    assert seen["options"] == {"num_ctx": 16384}


class _TinyCtxModel:
    """Stub ModelClient-like : num_ctx minuscule, aucun appel réseau."""

    num_ctx = 256

    def __init__(self):
        self.complete_calls = 0

    def complete(self, messages, tools=None):  # pragma: no cover - ne doit pas tourner
        self.complete_calls += 1
        raise AssertionError("le préflight doit refuser avant tout appel modèle")

    def close(self):
        pass


def test_run_campaign_aborts_on_tiny_num_ctx():
    model = _TinyCtxModel()
    scope = Scope(targets=["http://10.0.0.5:3000"], description="test")
    with pytest.raises(ContextBudgetError):
        run_campaign(scope=scope, model=model, max_iterations=1)
    assert model.complete_calls == 0
