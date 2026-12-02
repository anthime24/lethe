# SPDX-License-Identifier: Apache-2.0
"""Résilience du client modèle : retry sur 5xx transitoires + corps de réponse remonté.

Motivation : Ollama renvoie par intermittence un 500 sur le parsing des appels d'outils de
qwen3.5 (« XML syntax error: unexpected EOF ») — une erreur transitoire par génération, pas une
erreur de requête. Le client réessaie quelques fois, et fait remonter le corps de la réponse dans
l'erreur finale (``raise_for_status`` le masquait, ce qui a déjà caché une vraie cause par le passé).
"""

import httpx
import pytest

from lethe.model.client import ModelClient, ModelServerError


def _client(responses):
    c = ModelClient(base_url="http://x/v1", model="m", max_retries=3)
    posted = {"n": 0}

    def fake_post(url, json=None):
        posted["n"] += 1
        return responses.pop(0)

    c._client.post = fake_post  # type: ignore[assignment]
    c._posted = posted  # type: ignore[attr-defined]
    return c


def _ok(content="hi"):
    return httpx.Response(200, json={
        "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
        "usage": {},
    })


def test_retries_on_5xx_then_succeeds():
    c = _client([httpx.Response(500, text="xml error"), _ok("recovered")])
    resp = c.complete([{"role": "user", "content": "x"}])
    assert resp.content == "recovered"
    assert c._posted["n"] == 2  # a réessayé une fois


def test_raises_with_body_after_exhausting_retries():
    c = _client([httpx.Response(500, text="XML syntax error: unexpected EOF")] * 3)
    with pytest.raises(ModelServerError) as exc:
        c.complete([{"role": "user", "content": "x"}])
    assert "unexpected EOF" in str(exc.value)  # le corps est remonté
    assert c._posted["n"] == 3  # épuise les tentatives


def test_4xx_is_not_retried_but_body_surfaced():
    c = _client([httpx.Response(400, text="bad payload field")])
    with pytest.raises(ModelServerError) as exc:
        c.complete([{"role": "user", "content": "x"}])
    assert "bad payload field" in str(exc.value)
    assert c._posted["n"] == 1  # pas de retry sur 4xx


def test_success_first_try_no_retry():
    c = _client([_ok("once")])
    assert c.complete([{"role": "user", "content": "x"}]).content == "once"
    assert c._posted["n"] == 1


def test_reasoning_field_is_read_from_message():
    resp = httpx.Response(200, json={
        "choices": [{"message": {"content": "", "reasoning": "je réfléchis à la cible"}, "finish_reason": "stop"}],
        "usage": {},
    })
    c = _client([resp])
    assert c.complete([{"role": "user", "content": "x"}]).reasoning == "je réfléchis à la cible"


def test_reasoning_absent_defaults_to_empty():
    c = _client([_ok("hi")])
    assert c.complete([{"role": "user", "content": "x"}]).reasoning == ""
