"""Anthropic provider using the official SDK and structured JSON output.

Uses the Messages API with ``output_config.format`` (json_schema) so the model
returns a validated structured review, plus adaptive thinking for careful
security reasoning. Model, effort, and token limits are configurable; the
default model follows Anthropic's guidance (claude-opus-4-8).

Credentials resolve from the environment (ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN)
or an ``ant auth login`` profile — the zero-arg client picks them up.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
from typing import Any

from agent.llm.provider import LLMError, LLMProvider

_DEFAULT_MODEL = "claude-opus-4-8"


def _anthropic_installed() -> bool:
    return importlib.util.find_spec("anthropic") is not None


def _has_credentials() -> bool:
    if os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"):
        return True
    # `ant auth login` stores a profile the SDK reads automatically.
    cfg = Path.home() / ".config" / "anthropic"
    return cfg.exists()


class AnthropicProvider(LLMProvider):
    name = "anthropic"

    def __init__(
        self,
        model: str = _DEFAULT_MODEL,
        max_tokens: int = 8000,
        effort: str = "medium",
    ) -> None:
        self.model = model or _DEFAULT_MODEL
        self.max_tokens = max_tokens
        self.effort = effort
        self._client = None  # created lazily

    def is_available(self) -> bool:
        return _anthropic_installed() and _has_credentials()

    def _get_client(self):
        if self._client is None:
            import anthropic  # lazy import

            self._client = anthropic.Anthropic()
        return self._client

    def review(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        try:
            client = self._get_client()
            response = client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                thinking={"type": "adaptive"},
                output_config={
                    "effort": self.effort,
                    "format": {"type": "json_schema", "schema": schema},
                },
                system=system,
                messages=[{"role": "user", "content": user}],
            )
        except Exception as exc:  # noqa: BLE001 - surface as LLMError to the agent
            raise LLMError(f"Anthropic API call failed: {exc}") from exc

        # With output_config.format the response contains a text block of valid JSON.
        text = next(
            (b.text for b in response.content if getattr(b, "type", None) == "text"),
            None,
        )
        if not text:
            raise LLMError("Anthropic response contained no text block")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise LLMError(f"Anthropic response was not valid JSON: {exc}") from exc
