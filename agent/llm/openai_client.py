"""OpenAI provider using the official SDK and structured JSON output.

Uses the Chat Completions API with ``response_format`` json_schema (strict mode)
so the model returns a validated structured review. This is a genuine OpenAI
implementation (not an Anthropic-compatible shim).

Credentials resolve from ``OPENAI_API_KEY`` (or an org/base-url via the standard
OpenAI SDK environment variables). Model is configurable via ``llm.openai_model``.
"""

from __future__ import annotations

import importlib.util
import json
import os
from typing import Any

from agent.llm.provider import LLMError, LLMProvider

_DEFAULT_MODEL = "gpt-4o"


def _openai_installed() -> bool:
    return importlib.util.find_spec("openai") is not None


class OpenAIProvider(LLMProvider):
    name = "openai"

    def __init__(
        self,
        model: str = _DEFAULT_MODEL,
        max_tokens: int = 8000,
    ) -> None:
        self.model = model or _DEFAULT_MODEL
        self.max_tokens = max_tokens
        self._client = None  # created lazily

    def is_available(self) -> bool:
        return _openai_installed() and bool(os.environ.get("OPENAI_API_KEY"))

    def _get_client(self):
        if self._client is None:
            from openai import OpenAI  # lazy import

            self._client = OpenAI()
        return self._client

    def review(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        try:
            client = self._get_client()
            response = client.chat.completions.create(
                model=self.model,
                max_tokens=self.max_tokens,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                response_format={
                    "type": "json_schema",
                    "json_schema": {
                        "name": "finding_review",
                        "strict": True,
                        "schema": schema,
                    },
                },
            )
        except Exception as exc:  # noqa: BLE001 - surface as LLMError to the agent
            raise LLMError(f"OpenAI API call failed: {exc}") from exc

        text = response.choices[0].message.content
        if not text:
            raise LLMError("OpenAI response contained no content")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise LLMError(f"OpenAI response was not valid JSON: {exc}") from exc
