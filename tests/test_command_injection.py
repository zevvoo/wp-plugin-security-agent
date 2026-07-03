"""OS command injection taint tests.

The agent previously had ZERO command-injection coverage (PROJECT_STATUS §6.6:
exec/system/etc. were only reachable via the unauth-entrypoint path). This rule
tracks a request value flowing to a shell/exec sink. Interprocedural flows through
object properties (e.g. wp-db-backup) remain out of scope by design.

Semgrep-dependent assertions skip automatically when the binary is absent.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from agent.config import Config
from agent.findings.schema import Category
from agent.pipeline import ScanPipeline

SEMGREP_AVAILABLE = shutil.which("semgrep") is not None

FIXTURES = Path(__file__).resolve().parent / "fixtures"
CMD_VULN = FIXTURES / "vulnerable-plugins" / "command-injection-demo"
CMD_SAFE = FIXTURES / "safe-plugins" / "command-safe-demo"


def _pipeline(tmp_path):
    config = Config.load()
    config.default.setdefault("workspace", {})["root"] = str(tmp_path / "ws")
    return ScanPipeline(config=config)


@pytest.mark.skipif(not SEMGREP_AVAILABLE, reason="semgrep not installed")
def test_request_input_to_shell_is_detected(tmp_path):
    result = _pipeline(tmp_path).run_scan(CMD_VULN, scan_id="cmd_vuln")
    assert Category.COMMAND_INJECTION in {f.category for f in result.findings}, (
        "request input reaching exec()/shell_exec() not detected"
    )


@pytest.mark.skipif(not SEMGREP_AVAILABLE, reason="semgrep not installed")
def test_escapeshellarg_is_not_flagged(tmp_path):
    result = _pipeline(tmp_path).run_scan(CMD_SAFE, scan_id="cmd_safe")
    offenders = [
        f for f in result.findings if f.category == Category.COMMAND_INJECTION
    ]
    assert not offenders, f"escapeshellarg-guarded call flagged: {offenders}"
