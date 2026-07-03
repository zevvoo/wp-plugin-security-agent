"""Tests for the normalized finding schema and deduplication."""

from __future__ import annotations

from agent.findings.deduplicator import deduplicate
from agent.findings.schema import (
    Category,
    Confidence,
    Finding,
    Location,
    Severity,
    ToolName,
)


def _finding(rule="R1", file="a.php", line=10, sev=Severity.HIGH, tool=ToolName.SEMGREP):
    return Finding(
        rule_id=rule,
        title="t",
        category=Category.SQL_INJECTION,
        severity=sev,
        confidence=Confidence.MEDIUM,
        location=Location(file=file, line=line),
        tool=tool,
    )


def test_fingerprint_is_stable_and_deterministic():
    a = _finding()
    b = _finding()
    assert a.id == b.id
    assert a.id.startswith("FIND-")


def test_roundtrip_to_from_dict():
    f = _finding()
    d = f.to_dict()
    assert d["severity"] == "high"
    assert d["category"] == "SQL Injection"
    restored = Finding.from_dict(d)
    assert restored.id == f.id
    assert restored.severity is Severity.HIGH


def test_category_from_any_keyword_mapping():
    assert Category.from_any("reflected-xss issue") is Category.REFLECTED_XSS
    assert Category.from_any("possible sqli") is Category.SQL_INJECTION
    assert Category.from_any("nonce missing") is Category.CSRF
    assert Category.from_any(None) is Category.OTHER


def test_deduplicate_keeps_most_severe():
    low = _finding(sev=Severity.LOW)
    high = _finding(sev=Severity.HIGH)  # same fingerprint as low
    result = deduplicate([low, high])
    assert len(result) == 1
    assert result[0].severity is Severity.HIGH


def test_deduplicate_sorts_by_severity():
    findings = [
        _finding(rule="A", sev=Severity.LOW),
        _finding(rule="B", sev=Severity.CRITICAL),
        _finding(rule="C", sev=Severity.MEDIUM),
    ]
    result = deduplicate(findings)
    severities = [f.severity for f in result]
    assert severities == [Severity.CRITICAL, Severity.MEDIUM, Severity.LOW]
