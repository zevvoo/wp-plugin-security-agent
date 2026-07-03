"""SQLite persistence for scans and findings (design section 7.3).

Dependency-free (stdlib ``sqlite3``). Stores each scan's summary plus every
normalized finding (full fidelity as JSON), enabling scan history and diffing a
plugin across versions — "what got fixed / what's new".

Kept intentionally small for the MVP; the full table set (tool_runs, rag_*,
etc.) can be added without changing this interface.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agent.findings.schema import Finding

if TYPE_CHECKING:
    from agent.pipeline import ScanResult

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id        TEXT PRIMARY KEY,
    plugin_name    TEXT,
    plugin_version TEXT,
    author         TEXT,
    input_type     TEXT,
    num_findings   INTEGER,
    summary_json   TEXT,
    created_at     TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    pk          INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id  TEXT,
    scan_id     TEXT,
    rule_id     TEXT,
    title       TEXT,
    category    TEXT,
    severity    TEXT,
    confidence  TEXT,
    file        TEXT,
    line        INTEGER,
    tool        TEXT,
    cwe         TEXT,
    entrypoint  TEXT,
    data_json   TEXT,
    created_at  TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
"""


@dataclass
class ScanRow:
    scan_id: str
    plugin_name: str
    plugin_version: str
    num_findings: int
    created_at: str


@dataclass
class ScanDiff:
    """Comparison of two scans.

    ``moved`` holds findings that match by (rule, file, category) but at a
    different line — the same issue after unrelated edits shifted line numbers —
    so they are not mistaken for genuinely new/fixed findings.
    """

    scan_a: str
    scan_b: str
    new: list[Finding]
    fixed: list[Finding]
    moved: list[Finding]
    unchanged: list[Finding]


class FindingDB:
    def __init__(self, db_path: Path | str) -> None:
        self.path = Path(db_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "FindingDB":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ---- writes -----------------------------------------------------------

    def save_scan(self, result: "ScanResult") -> None:
        meta = result.metadata
        summary = result.summary()
        cur = self._conn.cursor()
        cur.execute(
            """INSERT OR REPLACE INTO scans
               (scan_id, plugin_name, plugin_version, author, input_type,
                num_findings, summary_json, created_at)
               VALUES (?,?,?,?,?,?,?,?)""",
            (
                result.scan_id,
                meta.plugin_name,
                meta.version,
                meta.author,
                result.input_type,
                len(result.findings),
                json.dumps(summary, ensure_ascii=False),
                _now(),
            ),
        )
        # Re-saving a scan_id replaces its findings (idempotent).
        cur.execute("DELETE FROM findings WHERE scan_id = ?", (result.scan_id,))
        for f in result.findings:
            cur.execute(
                """INSERT INTO findings
                   (finding_id, scan_id, rule_id, title, category, severity,
                    confidence, file, line, tool, cwe, entrypoint, data_json,
                    created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    f.id,
                    result.scan_id,
                    f.rule_id,
                    f.title,
                    f.category.value,
                    f.severity.value,
                    f.confidence.value,
                    f.location.file,
                    f.location.line,
                    f.tool.value,
                    f.cwe,
                    f.entrypoint,
                    json.dumps(f.to_dict(), ensure_ascii=False),
                    _now(),
                ),
            )
        self._conn.commit()

    # ---- reads ------------------------------------------------------------

    def list_scans(self) -> list[ScanRow]:
        rows = self._conn.execute(
            """SELECT scan_id, plugin_name, plugin_version, num_findings, created_at
               FROM scans ORDER BY created_at DESC"""
        ).fetchall()
        return [
            ScanRow(
                scan_id=r["scan_id"],
                plugin_name=r["plugin_name"] or "(unknown)",
                plugin_version=r["plugin_version"] or "?",
                num_findings=r["num_findings"] or 0,
                created_at=r["created_at"] or "",
            )
            for r in rows
        ]

    def get_findings(self, scan_id: str) -> list[Finding]:
        rows = self._conn.execute(
            "SELECT data_json FROM findings WHERE scan_id = ?", (scan_id,)
        ).fetchall()
        return [Finding.from_dict(json.loads(r["data_json"])) for r in rows]

    def scan_exists(self, scan_id: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM scans WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        return row is not None

    def diff(self, scan_a: str, scan_b: str) -> ScanDiff:
        """New/fixed/moved/unchanged findings from ``scan_a`` (old) to ``scan_b``.

        First matches by exact fingerprint (rule+file+line+tool) for
        ``unchanged``; then matches leftovers by the line-insensitive signature
        (rule+file+category) to separate ``moved`` from truly ``new``/``fixed``.
        """
        from collections import defaultdict

        a_list = self.get_findings(scan_a)
        b_list = self.get_findings(scan_b)
        a_ids = {f.id for f in a_list}
        b_ids = {f.id for f in b_list}
        common = a_ids & b_ids

        unchanged = [f for f in b_list if f.id in common]
        rem_a = [f for f in a_list if f.id not in common]
        rem_b = [f for f in b_list if f.id not in common]

        def sig(f: Finding) -> tuple[str, str, str]:
            return (f.rule_id, f.location.file, f.category.value)

        buckets: dict[tuple[str, str, str], list[Finding]] = defaultdict(list)
        for f in rem_a:
            buckets[sig(f)].append(f)

        moved: list[Finding] = []
        new: list[Finding] = []
        for f in rem_b:
            bucket = buckets.get(sig(f))
            if bucket:
                bucket.pop()  # consume one matching old finding
                moved.append(f)
            else:
                new.append(f)
        fixed = [f for bucket in buckets.values() for f in bucket]

        return ScanDiff(
            scan_a=scan_a, scan_b=scan_b, new=new, fixed=fixed, moved=moved, unchanged=unchanged
        )


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()
