# SPDX-License-Identifier: Apache-2.0
"""Client modèle OpenAI-compatible (vLLM, Ollama, etc.)."""

from __future__ import annotations

from dataclasses import dataclass, field

import httpx


@dataclass
class ModelResponse:
    """Réponse du modèle."""

    content: str = ""
    tool_use: dict | None = None
    stop_reason: str = "end_turn"
    usage: dict = field(default_factory=dict)


class ModelClient:
    """Client OpenAI-compatible pour le modèle local."""

    def __init__(
        self,
        base_url: str = "http://localhost:8000/v1",
        model: str = "Qwen/Qwen2.5-Coder-32B-Instruct",
        api_key: str = "none",
        temperature: float = 0.1,
        max_tokens: int = 4096,
        timeout: float = 120.0,
        num_ctx: int = 8192,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._api_key = api_key
        self._temperature = temperature
        self.max_tokens = max_tokens
        self.num_ctx = num_ctx
        self._client = httpx.Client(
            base_url=self._base_url,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=timeout,
        )

    def complete(
        self,
        messages: list[dict],
        tools: list[dict] | None = None,
    ) -> ModelResponse:
        """Appel au modèle. Supporte tool_use (function calling)."""
        payload: dict = {
            "model": self._model,
            "messages": messages,
            "temperature": self._temperature,
            "max_tokens": self.max_tokens,
        }

        if self.num_ctx:
            # options.num_ctx est la forme native d'Ollama ; un endpoint /v1 OpenAI-compatible (ex. vLLM) peut l'ignorer : lancer le moteur avec une fenêtre égale (le préflight refuse de démarrer sur le num_ctx déclaré du client).
            payload["options"] = {"num_ctx": self.num_ctx}

        if tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t.get("description", ""),
                        "parameters": t.get("parameters", {}),
                    },
                }
                for t in tools
            ]

        resp = self._client.post("/chat/completions", json=payload)
        resp.raise_for_status()
        data = resp.json()

        choice = data["choices"][0]
        message = choice["message"]
        stop_reason = choice.get("finish_reason", "stop")

        tool_use = None
        if message.get("tool_calls"):
            tc = message["tool_calls"][0]
            import json
            try:
                args = json.loads(tc["function"]["arguments"])
            except (json.JSONDecodeError, KeyError):
                args = {}
            tool_use = {"name": tc["function"]["name"], "args": args}

        return ModelResponse(
            content=message.get("content", "") or "",
            tool_use=tool_use,
            stop_reason=stop_reason,
            usage=data.get("usage", {}),
        )

    def close(self) -> None:
        self._client.close()
