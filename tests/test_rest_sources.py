"""REST-request-param taint source tests.

Proves the agent now tracks WP_REST_Request params (`$request->get_param(...)`)
as taint sources for SQLi / XSS / SSRF — the coverage gap recorded in
PROJECT_STATUS §6/§8 (ditty-class REST SSRF). Ditty itself was removed from
wordpress.org, so detection is proven on a synthetic fixture that mirrors the
same source→sink shape.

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
REST_VULN = FIXTURES / "vulnerable-plugins" / "rest-sources-demo"
REST_SAFE = FIXTURES / "safe-plugins" / "rest-safe-demo"


def _pipeline(tmp_path):
    config = Config.load()
    config.default.setdefault("workspace", {})["root"] = str(tmp_path / "ws")
    return ScanPipeline(config=config)


@pytest.mark.skipif(not SEMGREP_AVAILABLE, reason="semgrep not installed")
def test_rest_param_sources_are_tracked(tmp_path):
    """A REST-param source flowing to a sink is detected for all three classes."""
    result = _pipeline(tmp_path).run_scan(REST_VULN, scan_id="rest_vuln")
    categories = {f.category for f in result.findings}
    assert Category.SQL_INJECTION in categories, "REST-sourced SQLi not detected"
    assert Category.SSRF in categories, "REST-sourced SSRF (ditty-class) not detected"
    assert Category.REFLECTED_XSS in categories, "REST-sourced XSS not detected"


@pytest.mark.skipif(not SEMGREP_AVAILABLE, reason="semgrep not installed")
def test_rest_safe_plugin_is_clean(tmp_path):
    """Same REST-param sources, correctly sanitized -> no false positives."""
    result = _pipeline(tmp_path).run_scan(REST_SAFE, scan_id="rest_safe")
    offenders = [
        f
        for f in result.findings
        if f.category
        in {Category.SQL_INJECTION, Category.SSRF, Category.REFLECTED_XSS}
    ]
    assert not offenders, f"unexpected findings on sanitized REST fixture: {offenders}"
