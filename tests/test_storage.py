"""Tests for the Finding DB (SQLite persistence + diff)."""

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
from agent.pipeline import ScanResult
from agent.storage.db import FindingDB


def _finding(rule="r1", file="a.php", line=10, sev=Severity.HIGH, cat=Category.SQL_INJECTION):
    return Finding(
        rule_id=rule,
        title="t",
        category=cat,
        severity=sev,
        confidence=Confidence.HIGH,
        location=Location(file=file, line=line),
        tool=ToolName.SEMGREP,
        cwe="CWE-89",
    )


def _result(scan_id: str, findings, name="Demo", version="1.0.0") -> ScanResult:
    return ScanResult(
        scan_id=scan_id,
        input_type="folder",
        plugin_root=Path("/tmp/x"),
        metadata=PluginMetadata(plugin_name=name, version=version, author="A"),
        classified=ClassifiedFiles(root=Path("/tmp/x")),
        findings=findings,
    )


def test_save_and_read_back(tmp_path):
    db = FindingDB(tmp_path / "db.sqlite")
    db.save_scan(_result("scan1", [_finding(), _finding(rule="r2", line=20)]))

    scans = db.list_scans()
    assert len(scans) == 1
    assert scans[0].scan_id == "scan1"
    assert scans[0].num_findings == 2

    findings = db.get_findings("scan1")
    assert len(findings) == 2
    assert {f.cwe for f in findings} == {"CWE-89"}
    db.close()


def test_resave_is_idempotent(tmp_path):
    db = FindingDB(tmp_path / "db.sqlite")
    db.save_scan(_result("scan1", [_finding()]))
    db.save_scan(_result("scan1", [_finding(), _finding(rule="r2")]))  # re-save
    assert len(db.list_scans()) == 1  # not duplicated
    assert len(db.get_findings("scan1")) == 2  # replaced with the new set
    db.close()


def test_diff_new_and_fixed(tmp_path):
    db = FindingDB(tmp_path / "db.sqlite")
    # v1 has r1 and r2; v2 fixes r2 and introduces r3.
    db.save_scan(_result("v1", [_finding(rule="r1"), _finding(rule="r2", line=20)]))
    db.save_scan(_result("v2", [_finding(rule="r1"), _finding(rule="r3", line=30)]))

    diff = db.diff("v1", "v2")
    new_rules = {f.rule_id for f in diff.new}
    fixed_rules = {f.rule_id for f in diff.fixed}
    unchanged_rules = {f.rule_id for f in diff.unchanged}

    assert new_rules == {"r3"}
    assert fixed_rules == {"r2"}
    assert unchanged_rules == {"r1"}
    db.close()


def test_diff_detects_moved_finding(tmp_path):
    db = FindingDB(tmp_path / "db.sqlite")
    # Same rule + file + category, but the line shifted (unrelated edits above).
    db.save_scan(_result("v1", [_finding(rule="r1", file="a.php", line=10)]))
    db.save_scan(_result("v2", [_finding(rule="r1", file="a.php", line=25)]))

    diff = db.diff("v1", "v2")
    assert not diff.new  # not a genuinely new issue
    assert not diff.fixed  # not fixed either
    assert len(diff.moved) == 1
    assert diff.moved[0].location.line == 25
    db.close()


def test_scan_exists(tmp_path):
    db = FindingDB(tmp_path / "db.sqlite")
    db.save_scan(_result("s", [_finding()]))
    assert db.scan_exists("s")
    assert not db.scan_exists("nope")
    db.close()
