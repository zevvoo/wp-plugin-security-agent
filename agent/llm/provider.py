"""LLM provider abstraction.

The review layer talks to an :class:`LLMProvider` so the system can switch
between Anthropic, a mock (offline) provider, or others without changing the
review agent. Each provider takes a system prompt, a user prompt, and a JSON
schema, and returns a parsed structured object.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Callable

_PROMPTS_DIR = Path(__file__).parent / "prompts"
_SCHEMAS_DIR = Path(__file__).parent / "schemas"


def load_prompt(name: str) -> str:
    return (_PROMPTS_DIR / name).read_text(encoding="utf-8")


def load_schema(name: str) -> dict[str, Any]:
    return json.loads((_SCHEMAS_DIR / name).read_text(encoding="utf-8"))


class LLMError(Exception):
    """Raised when an LLM call fails in a way the agent should handle."""


class LLMProvider(ABC):
    name: str = "provider"

    @abstractmethod
    def is_available(self) -> bool:
        """Return True if this provider can actually make calls."""

    @abstractmethod
    def review(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        """Return a structured object conforming to ``schema``."""


class MockProvider(LLMProvider):
    """Deterministic, offline provider for tests and no-key development.

    By default it returns a schema-valid review that accepts the finding. Tests
    can inject a ``responder(user_prompt) -> dict`` to simulate other verdicts.
    """

    name = "mock"

    def __init__(self, responder: Callable[[str], dict[str, Any]] | None = None) -> None:
        self._responder = responder

    def is_available(self) -> bool:
        return True

    def review(self, system: str, user: str, schema: dict[str, Any]) -> dict[str, Any]:
        if self._responder is not None:
            return self._responder(user)
        return {
            "is_valid_finding": True,
            "confidence": "medium",
            "vulnerability_type": "Reviewed by mock provider",
            "severity": "medium",
            "cwe": "",
            "reason": "Mock provider: accepted the candidate without a real model call.",
            "evidence": "See the static-analysis evidence provided to the reviewer.",
            "impact": "Impact not assessed by the mock provider.",
            "exploitability": "Not assessed by the mock provider.",
            "recommendation": "Enable a real LLM provider for tailored remediation.",
            "patch_summary": "Apply the standard WordPress guard/sanitizer for this category.",
        }


def build_provider(config: Any) -> LLMProvider:
    """Construct a provider from the agent config (``llm.provider``)."""
    provider_name = str(config.get("llm.provider", "anthropic")).lower()
    if provider_name == "mock":
        return MockProvider()
    if provider_name == "anthropic":
        # Imported lazily so the package works without the anthropic SDK.
        from agent.llm.anthropic_client import AnthropicProvider

        return AnthropicProvider(
            model=config.get("llm.model", "claude-opus-4-8"),
            max_tokens=config.get("llm.max_tokens", 8000),
            effort=config.get("llm.effort", "medium"),
        )
    if provider_name == "openai":
        # Imported lazily so the package works without the openai SDK.
        from agent.llm.openai_client import OpenAIProvider

        return OpenAIProvider(
            model=config.get("llm.openai_model", "gpt-4o"),
            max_tokens=config.get("llm.max_tokens", 8000),
        )
    raise LLMError(f"Unknown LLM provider: {provider_name}")
