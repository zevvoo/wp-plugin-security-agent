"""Semgrep runner — the core static-analysis engine of the MVP.

Runs semgrep with the custom WordPress rule pack (``rules/semgrep``) plus any
extra registry configs, parses the JSON output, and maps each result into the
normalized :class:`~agent.findings.schema.Finding` schema.

Rule authors control severity/category/CWE via each rule's ``metadata`` block;
this runner reads those fields so the normalized finding is faithful to the
rule's intent.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent.analysis.tool_runner import ToolResult, ToolRunner
from agent.findings.schema import (
    Category,
    Confidence,
    Finding,
    Location,
    Severity,
    ToolName,
)

# semgrep severities -> our Severity enum. Rules may override via metadata.
_SEMGREP_SEVERITY = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
}


class SemgrepRunner(ToolRunner):
    tool_name = ToolName.SEMGREP
    binary = "semgrep"

    def __init__(
        self,
        custom_rules_dir: Path,
        extra_configs: list[str] | None = None,
        exclude_rules: list[str] | None = None,
        timeout_seconds: int = 300,
    ) -> None:
        super().__init__(timeout_seconds=timeout_seconds)
        self.custom_rules_dir = Path(custom_rules_dir)
        self.extra_configs = extra_configs or []
        self.exclude_rules = exclude_rules or []

    def _build_command(self, target: Path) -> list[str]:
        cmd = [self.binary, "--json", "--quiet", "--disable-version-check"]
        # Custom WordPress rule pack is always included when present.
        if self.custom_rules_dir.exists():
            cmd += ["--config", str(self.custom_rules_dir)]
        for cfg in self.extra_configs:
            cmd += ["--config", cfg]
        # Suppress redundant community rules superseded by our own.
        for rule_id in self.exclude_rules:
            cmd += ["--exclude-rule", rule_id]
        cmd.append(str(target))
        return cmd

    def run(self, plugin_root: Path, files: list[str] | None = None) -> ToolResult:
        if not self.is_available():
            return self._skipped("semgrep binary not found on PATH")
        if not self.custom_rules_dir.exists() and not self.extra_configs:
            return self._skipped("no semgrep rules configured")

        command = self._build_command(plugin_root)
        try:
            proc = self._run_subprocess(command)
        except FileNotFoundError:
            return self._skipped("semgrep binary not found on PATH")
        except Exception as exc:  # noqa: BLE001 - surface as skip, don't crash
            result = self._skipped(f"semgrep execution failed: {exc}")
            result.command = command
            return result

        result = ToolResult(
            tool=self.tool_name,
            command=command,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )
        result.findings = self._parse(proc.stdout, plugin_root)
        return result

    # ---- parsing ----------------------------------------------------------

    def _parse(self, stdout: str, plugin_root: Path) -> list[Finding]:
        if not stdout.strip():
            return []
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError:
            return []

        findings: list[Finding] = []
        for item in payload.get("results", []):
            findings.append(self._map_result(item, plugin_root))
        return findings

    def _map_result(self, item: dict[str, Any], plugin_root: Path) -> Finding:
        extra = item.get("extra", {})
        metadata = extra.get("metadata", {}) or {}
        start = item.get("start", {})
        end = item.get("end", {})

        # File path relative to the plugin root for portable reporting.
        raw_path = item.get("path", "")
        try:
            rel_path = str(Path(raw_path).relative_to(plugin_root))
        except ValueError:
            rel_path = raw_path

        rule_id = item.get("check_id", "semgrep-rule")

        severity = self._resolve_severity(extra, metadata)
        confidence = self._resolve_confidence(metadata)
        category = Category.from_any(
            metadata.get("category")
            or metadata.get("vulnerability")
            or (metadata.get("cwe") if isinstance(metadata.get("cwe"), str) else None)
        )
        # Community rules (e.g. registry p/php) rarely set our category names;
        # fall back to inferring the class from the rule id so findings aren't
        # all bucketed as "Other".
        if category is Category.OTHER:
            category = Category.from_any(rule_id.replace(".", " ").replace("-", " "))

        location = Location(
            file=rel_path,
            line=int(start.get("line", 0) or 0),
            end_line=int(end.get("line", 0) or 0) or None,
            column=start.get("col"),
            snippet=extra.get("lines"),
        )

        return Finding(
            rule_id=rule_id,
            title=metadata.get("title") or rule_id.split(".")[-1],
            category=category,
            severity=severity,
            confidence=confidence,
            location=location,
            tool=self.tool_name,
            message=extra.get("message", "") or metadata.get("message", ""),
            cwe=_first_str(metadata.get("cwe")),
            owasp=_first_str(metadata.get("owasp")),
            raw_evidence={
                "check_id": rule_id,
                "semgrep_severity": extra.get("severity"),
                "metadata": metadata,
            },
        )

    @staticmethod
    def _resolve_severity(extra: dict, metadata: dict) -> Severity:
        # Rule metadata may specify an explicit severity that we honor first.
        meta_sev = str(metadata.get("severity", "")).strip().lower()
        for member in Severity:
            if member.value == meta_sev:
                return member
        return _SEMGREP_SEVERITY.get(str(extra.get("severity", "")).upper(), Severity.MEDIUM)

    @staticmethod
    def _resolve_confidence(metadata: dict) -> Confidence:
        conf = str(metadata.get("confidence", "")).strip().lower()
        mapping = {
            "high": Confidence.HIGH,
            "medium": Confidence.MEDIUM,
            "low": Confidence.LOW,
        }
        return mapping.get(conf, Confidence.MEDIUM)


def _first_str(value: Any) -> str | None:
    """Semgrep metadata fields like ``cwe`` can be a string or a list."""
    if isinstance(value, list):
        return str(value[0]) if value else None
    if isinstance(value, str):
        return value
    return None
