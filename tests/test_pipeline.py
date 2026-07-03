"""End-to-end pipeline tests.

Semgrep-dependent assertions are skipped automatically when the semgrep binary
is not installed, so the suite passes in minimal environments while still
exercising the full flow where the tool is present.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from agent.config import Config
from agent.findings.schema import Category
from agent.pipeline import ScanPipeline

SEMGREP_AVAILABLE = shutil.which("semgrep") is not None


def _pipeline(tmp_path):
    config = Config.load()
    # Redirect the workspace into the test's tmp dir.
    config.default.setdefault("workspace", {})["root"] = str(tmp_path / "ws")
    return ScanPipeline(config=config)


def test_pipeline_runs_and_parses_metadata(tmp_path, vuln_plugin_dir):
    result = _pipeline(tmp_path).run_scan(vuln_plugin_dir, scan_id="scan_pipe")
    assert result.metadata.plugin_name == "Vulnerable Demo Plugin"
    assert result.classified.counts()["php"] >= 1
    # Summary must be JSON-serializable.
    summary = result.summary()
    assert summary["scan_id"] == "scan_pipe"


@pytest.mark.skipif(not SEMGREP_AVAILABLE, reason="semgrep not installed")
def test_pipeline_detects_vulnerabilities(tmp_path, vuln_plugin_dir):
    result = _pipeline(tmp_path).run_scan(vuln_plugin_dir, scan_id="scan_vuln")
    categories = {f.category for f in result.findings}
    # At minimum the high-signal rules should fire on the fixture.
    assert result.findings, "expected findings on the vulnerable fixture"
    assert Category.SQL_INJECTION in categories or Category.REFLECTED_XSS in categories


@pytest.mark.skipif(not SEMGREP_AVAILABLE, reason="semgrep not installed")
def test_pipeline_safe_plugin_has_fewer_findings(tmp_path, safe_plugin_dir, vuln_plugin_dir):
    pipe = _pipeline(tmp_path)
    vuln = pipe.run_scan(vuln_plugin_dir, scan_id="v")
    safe = pipe.run_scan(safe_plugin_dir, scan_id="s")
    assert len(safe.findings) < len(vuln.findings)


def test_pipeline_llm_review_with_mock_provider(tmp_path):
    """LLM review runs end-to-end with the offline mock provider (no semgrep needed).

    The entrypoints-demo fixture produces a WP-context finding regardless of
    semgrep, so the mock reviewer always has something to review.
    """
    fixture = (
        Path(__file__).resolve().parent
        / "fixtures"
        / "vulnerable-plugins"
        / "entrypoints-demo"
    )
    config = Config.load()
    config.default.setdefault("workspace", {})["root"] = str(tmp_path / "ws")
    config.default.setdefault("llm", {}).update({"enabled": True, "provider": "mock"})
    result = ScanPipeline(config=config).run_scan(fixture, scan_id="scan_llm")

    assert result.findings, "expected at least one generated finding to review"
    assert any(f.review is not None for f in result.findings)
    assert any("LLM review (mock) completed" in w for w in result.warnings)
