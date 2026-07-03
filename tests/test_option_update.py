"""Arbitrary Option Update taint tests.

Proves options.yml (converted to taint mode 2026-07-02) tracks a request-controlled
OPTION NAME / user-meta KEY through intermediate variables to update_option()/
update_user_meta() — the variable-flow shape that defeated the old direct-pattern
rule and caused both real Option-Update CVEs to be missed (PROJECT_STATUS §6.1:
wp-gdpr CVE-2018-19207, wpc-smart-upsell CVE-2025-30772).

Precision guard: a request VALUE saved into a FIXED option name / meta key (the
common legitimate settings-save) must NOT be flagged.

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
OPT_VULN = FIXTURES / "vulnerable-plugins" / "option-update-demo"
OPT_SAFE = FIXTURES / "safe-plugins" / "option-safe-demo"


def _pipeline(tmp_path):
    config = Config.load()
    config.default.setdefault("workspace", {})["root"] = str(tmp_path / "ws")
    return ScanPipeline(config=config)


@pytest.mark.skipif(not SEMGREP_AVAILABLE, reason="semgrep not installed")
def test_tainted_option_name_is_detected(tmp_path):
    """A request-controlled option name / meta key reaching update_option is flagged."""
    result = _pipeline(tmp_path).run_scan(OPT_VULN, scan_id="opt_vuln")
    categories = {f.category for f in result.findings}
    assert Category.ARBITRARY_OPTION_UPDATE in categories, (
        "variable-flow arbitrary option update not detected"
    )


@pytest.mark.skipif(not SEMGREP_AVAILABLE, reason="semgrep not installed")
def test_fixed_option_name_is_not_flagged(tmp_path):
    """A request value saved into a FIXED option name / meta key is not an
    arbitrary option update -> no false positive."""
    result = _pipeline(tmp_path).run_scan(OPT_SAFE, scan_id="opt_safe")
    offenders = [
        f for f in result.findings if f.category == Category.ARBITRARY_OPTION_UPDATE
    ]
    assert not offenders, f"false positive on fixed-name settings save: {offenders}"
