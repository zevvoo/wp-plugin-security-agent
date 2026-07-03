"""Tests for the PHPCS runner parser and cross-tool deduplication."""

from __future__ import annotations

import json
from pathlib import Path

from agent.analysis.phpcs_runner import PhpcsRunner
from agent.findings.deduplicator import deduplicate
from agent.findings.schema import (
    Category,
    Confidence,
    Finding,
    Location,
    Severity,
    ToolName,
)


def test_phpcs_parses_json_report():
    # Realistic phpcs --report=json shape.
    report = {
        "files": {
            "/plugin/init.php": {
                "errors": 2,
                "warnings": 0,
                "messages": [
                    {
                        "message": "All output should be run through an escaping function",
                        "source": "WordPress.Security.EscapeOutput.OutputNotEscaped",
                        "severity": 5,
                        "type": "ERROR",
                        "line": 19,
                        "column": 6,
                    },
                    {
                        "message": "Use placeholders and $wpdb->prepare()",
                        "source": "WordPress.DB.PreparedSQL.InterpolatedNotPrepared",
                        "severity": 5,
                        "type": "ERROR",
                        "line": 26,
                        "column": 10,
                    },
                ],
            }
        }
    }
    runner = PhpcsRunner()
    findings = runner._parse(json.dumps(report), Path("/plugin"))

    assert len(findings) == 2
    by_cat = {f.category: f for f in findings}
    assert Category.REFLECTED_XSS in by_cat
    assert Category.SQL_INJECTION in by_cat
    assert by_cat[Category.REFLECTED_XSS].location.file == "init.php"
    assert by_cat[Category.SQL_INJECTION].cwe == "CWE-89"
    assert all(f.tool is ToolName.PHPCS_WPCS for f in findings)
    assert all(f.confidence is Confidence.LOW for f in findings)


def _finding(tool, sev=Severity.HIGH, cat=Category.SQL_INJECTION, line=26, rule="r"):
    return Finding(
        rule_id=rule, title="t", category=cat, severity=sev,
        confidence=Confidence.MEDIUM, location=Location(file="init.php", line=line),
        tool=tool,
    )


def test_cross_tool_dedup_merges_and_records():
    semgrep = _finding(ToolName.SEMGREP, sev=Severity.HIGH, rule="wp-sqli-taint")
    phpcs = _finding(ToolName.PHPCS_WPCS, sev=Severity.MEDIUM, rule="WordPress.DB.PreparedSQL")
    result = deduplicate([semgrep, phpcs])

    # Same file+line+category from two tools -> one finding, the stronger one.
    assert len(result) == 1
    assert result[0].tool is ToolName.SEMGREP  # higher severity kept
    assert "phpcs-wpcs" in result[0].raw_evidence["also_detected_by"]


def test_cross_tool_dedup_keeps_same_tool_distinct():
    # Two different rules from the SAME tool at one location stay separate.
    a = _finding(ToolName.SEMGREP, rule="ruleA")
    b = _finding(ToolName.SEMGREP, rule="ruleB")
    result = deduplicate([a, b])
    assert len(result) == 2
