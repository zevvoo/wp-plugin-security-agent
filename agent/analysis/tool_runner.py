"""Base abstraction for static-analysis tool runners.

Every concrete runner (semgrep, phpcs, plugin-check, ...) subclasses
:class:`ToolRunner`, reports whether its backing binary is available, executes
the tool over a plugin workspace, and returns:

  * a :class:`ToolResult` with the raw output preserved for auditability, and
  * a list of normalized :class:`~agent.findings.schema.Finding` objects.

Runners degrade gracefully: if the tool binary is missing, ``is_available()``
returns ``False`` and the orchestrator skips the runner with a warning instead
of crashing (design risk: external tool dependencies).
"""

from __future__ import annotations

import shutil
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent.findings.schema import Finding, ToolName


@dataclass
class ToolResult:
    """Raw execution record for one tool run (stored for auditability)."""

    tool: ToolName
    command: list[str]
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    skipped: bool = False
    skip_reason: str | None = None
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool.value,
            "command": self.command,
            "returncode": self.returncode,
            "skipped": self.skipped,
            "skip_reason": self.skip_reason,
            "num_findings": len(self.findings),
            # stdout/stderr intentionally truncated in the summary dict.
            "stderr": self.stderr[:2000],
        }


class ToolRunner(ABC):
    tool_name: ToolName
    #: Executable to probe for on PATH.
    binary: str = ""

    def __init__(self, timeout_seconds: int = 300) -> None:
        self.timeout_seconds = timeout_seconds

    def is_available(self) -> bool:
        """Return True if the backing binary can be found on PATH."""
        if not self.binary:
            return False
        return shutil.which(self.binary) is not None

    def _skipped(self, reason: str) -> ToolResult:
        return ToolResult(
            tool=self.tool_name,
            command=[],
            returncode=None,
            skipped=True,
            skip_reason=reason,
        )

    def _run_subprocess(self, command: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            command,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=self.timeout_seconds,
        )

    @abstractmethod
    def run(self, plugin_root: Path, files: list[str] | None = None) -> ToolResult:
        """Execute the tool over ``plugin_root`` and return a ToolResult."""
        raise NotImplementedError
