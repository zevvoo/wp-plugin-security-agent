"""Tests for the self-contained HTML report generator."""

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
from agent.reports.html import generate_html
from agent.pipeline import ScanResult


def _result(tmp_path: Path, findings) -> ScanResult:
    root = tmp_path / "plugin"
    root.mkdir(parents=True, exist_ok=True)
    (root / "main.php").write_text("<?php\n" + "\n".join(f"line {i}" for i in range(1, 20)))
    return ScanResult(
        scan_id="scan_html",
        input_type="folder",
        plugin_root=root,
        metadata=PluginMetadata(plugin_name="Demo", version="1.0.0", author="A"),
        classified=ClassifiedFiles(root=root, php=["main.php"]),
        findings=findings,
    )


def _finding(sev=Severity.HIGH, line=5, review=None):
    return Finding(
        rule_id="wp-sqli-taint",
        title="Untrusted input reaches a $wpdb query",
        category=Category.SQL_INJECTION,
        severity=sev,
        confidence=Confidence.HIGH,
        location=Location(file="main.php", line=line),
        tool=ToolName.SEMGREP,
        message="request data reaches a query",
        cwe="CWE-89",
        review=review,
    )


def test_html_is_self_contained_document(tmp_path):
    doc = generate_html(_result(tmp_path, [_finding()]))
    assert doc.startswith("<!DOCTYPE html>")
    assert 'data-theme="dark"' in doc  # dark mode default
    assert "<style>" in doc and "http" not in doc.split("<style>")[0]  # no external head deps
    assert "localStorage" in doc  # theme toggle persistence
    assert "id=\"tg\"" in doc  # toggle button


def test_html_renders_findings_collapsible(tmp_path):
    doc = generate_html(_result(tmp_path, [_finding()]))
    assert "<details" in doc
    assert "<summary>" in doc
    # High severity is open by default.
    assert "<details class=\"finding high\" open>" in doc
    assert "CWE-89" in doc
    assert "Untrusted input reaches a $wpdb query" in doc


def test_html_low_severity_collapsed(tmp_path):
    doc = generate_html(_result(tmp_path, [_finding(sev=Severity.LOW)]))
    assert "<details class=\"finding low\">" in doc  # no 'open'


def test_html_shows_llm_review_and_corroboration(tmp_path):
    f = _finding(review={
        "is_valid_finding": True, "confidence": "high", "vulnerability_type": "SQLi",
        "severity": "high", "cwe": "CWE-89", "reason": "tainted flow",
        "evidence": "x", "impact": "db compromise", "exploitability": "unauth",
        "recommendation": "use prepare", "patch_summary": "$wpdb->prepare(...)",
    })
    f.raw_evidence["also_detected_by"] = ["phpcs-wpcs"]
    doc = generate_html(_result(tmp_path, [f]))
    assert "LLM review" in doc
    assert "corroborated by phpcs-wpcs" in doc
    assert "db compromise" in doc


def test_html_escapes_content(tmp_path):
    f = _finding()
    f.title = "XSS <script>alert(1)</script>"
    doc = generate_html(_result(tmp_path, [f]))
    assert "<script>alert(1)</script>" not in doc
    assert "&lt;script&gt;" in doc
