"""Unit tests for SemgrepRunner command construction (no semgrep needed)."""

from __future__ import annotations

from pathlib import Path

from agent.analysis.semgrep_runner import SemgrepRunner


def test_build_command_includes_configs_and_excludes(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    runner = SemgrepRunner(
        custom_rules_dir=rules,
        extra_configs=["p/php"],
        exclude_rules=["a.b.echoed-request", "a.b.printed-request"],
    )
    cmd = runner._build_command(tmp_path / "plugin")

    assert "--config" in cmd
    assert str(rules) in cmd
    assert "p/php" in cmd
    # Each excluded rule is passed with --exclude-rule.
    assert cmd.count("--exclude-rule") == 2
    assert "a.b.echoed-request" in cmd
    assert "a.b.printed-request" in cmd


def test_build_command_without_extras(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    runner = SemgrepRunner(custom_rules_dir=rules)
    cmd = runner._build_command(tmp_path / "plugin")
    assert "--exclude-rule" not in cmd
    assert cmd[-1] == str(tmp_path / "plugin")
