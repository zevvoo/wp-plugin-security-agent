"""Tests for the Markdown report generator."""

from __future__ import annotations

from pathlib import Path

from agent.findings.schema import (
    Category,
    Confidence,
    Finding,
    Location,
    Severity,
    ToolName,
)
from agent.ingestion.file_classifier import ClassifiedFiles
from agent.ingestion.metadata_parser import PluginMetadata
from agent.reports.knowledge import remediation_for
from agent.reports.markdown import generate_markdown
from agent.pipeline import ScanResult


def _result(tmp_path: Path, findings) -> ScanResult:
    root = tmp_path / "plugin"
    root.mkdir(parents=True, exist_ok=True)
    (root / "main.php").write_text(
        "<?php\n" + "\n".join(f"// line {i}" for i in range(1, 20)),
        encoding="utf-8",
    )
    classified = ClassifiedFiles(root=root, php=["main.php"])
    meta = PluginMetadata(plugin_name="Demo", version="1.0.0", author="A")
    return ScanResult(
        scan_id="scan_test",
        input_type="folder",
        plugin_root=root,
        metadata=meta,
        classified=classified,
        findings=findings,
    )


def _finding(sev=Severity.HIGH, cat=Category.SQL_INJECTION, rule="r1", line=5):
    return Finding(
        rule_id=rule,
        title="Test finding",
        category=cat,
        severity=sev,
        confidence=Confidence.HIGH,
        location=Location(file="main.php", line=line),
        tool=ToolName.SEMGREP,
        message="Something unsafe happens here.",
        cwe="CWE-89",
    )


def test_report_has_core_sections(tmp_path):
    md = generate_markdown(_result(tmp_path, [_finding()]))
    for heading in [
        "# WordPress Plugin Security Analysis Report",
        "## Plugin Summary",
        "## Executive Summary",
        "## Findings",
        "## Tool Results",
        "## Limitations",
    ]:
        assert heading in md
    assert "Demo" in md and "1.0.0" in md


def test_report_includes_remediation_and_excerpt(tmp_path):
    md = generate_markdown(_result(tmp_path, [_finding()]))
    assert "#### Suggested Patch" in md
    assert "$wpdb->prepare" in md  # SQLi patch from the knowledge base
    assert "```php" in md
    assert "> " in md  # the marked target line in the code excerpt


def test_report_empty_findings(tmp_path):
    md = generate_markdown(_result(tmp_path, []))
    assert "No findings" in md
    assert "**Total findings:** 0" in md


def test_report_caps_details_per_rule(tmp_path):
    # 8 findings of the same rule -> only 5 detailed sections, rest in appendix.
    findings = [_finding(line=i, rule="same") for i in range(1, 9)]
    md = generate_markdown(_result(tmp_path, findings))
    assert md.count("### ") >= 5  # detailed sections (numbered)
    assert "### Additional Findings" in md


def test_report_renders_llm_review(tmp_path):
    f = _finding()
    f.review = {
        "is_valid_finding": True,
        "confidence": "high",
        "vulnerability_type": "SQL Injection",
        "severity": "high",
        "cwe": "CWE-89",
        "reason": "tainted input reaches the query",
        "evidence": "concatenated $_GET",
        "impact": "LLM-authored impact text",
        "exploitability": "unauthenticated remote",
        "recommendation": "LLM-authored recommendation",
        "patch_summary": "$wpdb->prepare(...)",
    }
    md = generate_markdown(_result(tmp_path, [f]))
    assert "#### LLM Review" in md
    assert "valid" in md
    assert "LLM-authored impact text" in md  # LLM text overrides static knowledge
    assert "#### Exploitability" in md
    assert "unauthenticated remote" in md


def test_knowledge_covers_all_categories():
    # Every category must resolve to some remediation (generic fallback allowed).
    for cat in Category:
        rem = remediation_for(cat)
        assert rem.impact and rem.recommendation and rem.patch
