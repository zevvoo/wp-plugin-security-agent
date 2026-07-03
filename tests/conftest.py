"""Shared pytest fixtures and path helpers."""

from __future__ import annotations

from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
FIXTURES = TESTS_DIR / "fixtures"
VULN_PLUGIN = FIXTURES / "vulnerable-plugins" / "vuln-demo"
SAFE_PLUGIN = FIXTURES / "safe-plugins" / "safe-demo"


@pytest.fixture
def vuln_plugin_dir() -> Path:
    return VULN_PLUGIN


@pytest.fixture
def safe_plugin_dir() -> Path:
    return SAFE_PLUGIN
