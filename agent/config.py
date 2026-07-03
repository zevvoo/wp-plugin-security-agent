"""Configuration loading for the security analysis agent.

Loads ``config/default.yaml`` and ``config/tools.yaml`` and exposes them as
plain dictionaries with light dotted-path access. Kept intentionally simple for
the MVP; can be replaced by pydantic settings later without changing callers.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

# Repository root = parent of the ``agent`` package directory.
REPO_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = REPO_ROOT / "config"


class Config:
    """Merged view over the agent's YAML configuration files."""

    def __init__(self, default: dict[str, Any], tools: dict[str, Any]) -> None:
        self.default = default or {}
        self.tools = tools or {}

    @classmethod
    def load(
        cls,
        default_path: Path | None = None,
        tools_path: Path | None = None,
    ) -> "Config":
        default_path = default_path or (CONFIG_DIR / "default.yaml")
        tools_path = tools_path or (CONFIG_DIR / "tools.yaml")
        return cls(
            default=_read_yaml(default_path),
            tools=_read_yaml(tools_path),
        )

    def get(self, dotted_key: str, fallback: Any = None) -> Any:
        """Fetch ``a.b.c`` from the default config, returning ``fallback``."""
        node: Any = self.default
        for part in dotted_key.split("."):
            if not isinstance(node, dict) or part not in node:
                return fallback
            node = node[part]
        return node

    def tool(self, name: str) -> dict[str, Any]:
        """Return the config block for an external tool (``semgrep`` etc.)."""
        return self.tools.get(name, {})

    def resolve_path(self, value: str | Path) -> Path:
        """Resolve a config path relative to the repo root unless absolute."""
        p = Path(value)
        return p if p.is_absolute() else (REPO_ROOT / p)


def _read_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}
