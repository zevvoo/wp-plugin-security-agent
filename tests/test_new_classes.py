"""Detection tests for the vuln classes added in the 2026-07-03 broad-validation
round: open redirect, PHP code injection, variable-flow object injection,
concatenated file inclusion, and untrusted XML parsing (XXE).

Each rule was measured for zero corpus noise before being kept (PROJECT_STATUS §6.7).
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
INJECTION = FIXTURES / "vulnerable-plugins" / "injection-classes-demo"
OR_VULN = FIXTURES / "vulnerable-plugins" / "open-redirect-demo"
OR_SAFE = FIXTURES / "safe-plugins" / "open-redirect-safe-demo"
EXEC_VECTORS = FIXTURES / "vulnerable-plugins" / "exec-vectors-demo"


def _cats(tmp_path, fixture, scan_id):
    config = Config.load()
    config.default.setdefault("workspace", {})["root"] = str(tmp_path / "ws")
    result = ScanPipeline(config=config).run_scan(fixture, scan_id=scan_id)
    return {f.category for f in result.findings}


@pytest.mark.skipif(not SEMGREP_AVAILABLE, reason="semgrep not installed")
def test_injection_classes_detected(tmp_path):
    cats = _cats(tmp_path, INJECTION, "inj")
    assert Category.CODE_INJECTION in cats, "eval() code injection not detected"
    assert Category.UNSAFE_DESERIALIZATION in cats, "variable-flow object injection not detected"
    assert Category.LOCAL_FILE_INCLUSION in cats, "concatenated include LFI not detected"
    assert Category.XXE in cats, "untrusted XML parse not detected"


@pytest.mark.skipif(not SEMGREP_AVAILABLE, reason="semgrep not installed")
def test_exec_vectors_detected(tmp_path):
    cats = _cats(tmp_path, EXEC_VECTORS, "exec")
    assert Category.SSRF in cats, "cURL-based SSRF not detected"
    assert Category.VARIABLE_OVERWRITE in cats, "extract/parse_str overwrite not detected"
    # NB: request-controlled call_user_func is intentionally NOT asserted as
    # CODE_INJECTION — that sink was reverted as too FP-prone (§6.8); the dynamic
    # callable is still surfaced by the p/php "tainted-callable" rule.


@pytest.mark.skipif(not SEMGREP_AVAILABLE, reason="semgrep not installed")
def test_open_redirect_detected(tmp_path):
    assert Category.OPEN_REDIRECT in _cats(tmp_path, OR_VULN, "or_vuln")


@pytest.mark.skipif(not SEMGREP_AVAILABLE, reason="semgrep not installed")
def test_open_redirect_validated_is_clean(tmp_path):
    cats = _cats(tmp_path, OR_SAFE, "or_safe")
    assert Category.OPEN_REDIRECT not in cats, "wp_validate_redirect/wp_safe_redirect flagged"
