"""PHP_CodeSniffer runner with the WordPress Coding Standards security sniffs.

Complements the Semgrep engine with the official WordPress security sniffs
(escaping, nonce verification, prepared SQL). phpcs findings are lower-confidence
by default (they are lint-style heuristics), but they corroborate Semgrep and
catch cases in contexts the taint rules don't reach.

Resolves the phpcs binary from PATH or a Composer global install
(``~/.composer/vendor/bin`` / ``~/.config/composer/vendor/bin``). Degrades
gracefully when phpcs/WPCS are not installed.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from agent.analysis.tool_runner import ToolResult, ToolRunner
from agent.findings.schema import (
    Category,
    Confidence,
    Finding,
    Location,
    Severity,
    ToolName,
)

# High-signal WordPress security sniffs. The noisiest sniffs (e.g. every
# unvalidated superglobal access) are intentionally excluded to limit FPs.
_DEFAULT_SNIFFS = [
    "WordPress.Security.EscapeOutput",
    "WordPress.Security.NonceVerification",
    "WordPress.DB.PreparedSQL",
    "WordPress.DB.PreparedSQLPlaceholders",
]

# Map a sniff source prefix to (Category, CWE, Severity).
_SNIFF_MAP = [
    ("WordPress.Security.EscapeOutput", Category.REFLECTED_XSS, "CWE-79", Severity.HIGH),
    ("WordPress.Security.NonceVerification", Category.CSRF, "CWE-352", Severity.MEDIUM),
    ("WordPress.DB.PreparedSQL", Category.SQL_INJECTION, "CWE-89", Severity.HIGH),
]


def _composer_bin_candidates() -> list[str]:
    home = Path.home()
    return [
        str(home / ".composer" / "vendor" / "bin" / "phpcs"),
        str(home / ".config" / "composer" / "vendor" / "bin" / "phpcs"),
    ]


class PhpcsRunner(ToolRunner):
    tool_name = ToolName.PHPCS_WPCS
    binary = "phpcs"

    def __init__(
        self,
        standard: str = "WordPress",
        sniffs: list[str] | None = None,
        bin_path: str | None = None,
        timeout_seconds: int = 300,
    ) -> None:
        super().__init__(timeout_seconds=timeout_seconds)
        self.standard = standard
        self.sniffs = sniffs or _DEFAULT_SNIFFS
        self.bin = self._resolve_bin(bin_path)

    def _resolve_bin(self, configured: str | None) -> str:
        for cand in [configured, "phpcs", *_composer_bin_candidates()]:
            if not cand:
                continue
            if shutil.which(cand) or Path(cand).exists():
                return cand
        return configured or "phpcs"

    def is_available(self) -> bool:
        return shutil.which(self.bin) is not None or Path(self.bin).exists()

    def run(self, plugin_root: Path, files: list[str] | None = None) -> ToolResult:
        if not self.is_available():
            return self._skipped("phpcs binary / WPCS not installed")

        targets = (
            [str(plugin_root / f) for f in files] if files else [str(plugin_root)]
        )
        if not targets:
            return self._skipped("no PHP files to analyze")

        command = [
            self.bin,
            f"--standard={self.standard}",
            f"--sniffs={','.join(self.sniffs)}",
            "--report=json",
            "--extensions=php",
            *targets,
        ]
        try:
            proc = self._run_subprocess(command)
        except FileNotFoundError:
            return self._skipped("phpcs binary not found")
        except Exception as exc:  # noqa: BLE001
            result = self._skipped(f"phpcs execution failed: {exc}")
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
        for path, filedata in payload.get("files", {}).items():
            try:
                rel = str(Path(path).relative_to(plugin_root))
            except ValueError:
                rel = path
            for msg in filedata.get("messages", []):
                findings.append(self._map(msg, rel))
        return findings

    def _map(self, msg: dict, rel_path: str) -> Finding:
        source = msg.get("source", "phpcs")
        category, cwe, severity = _classify(source)
        return Finding(
            rule_id=source,
            title=source.split(".")[-1],
            category=category,
            severity=severity,
            confidence=Confidence.LOW,  # phpcs is a heuristic linter
            location=Location(
                file=rel_path,
                line=int(msg.get("line", 0) or 0),
                column=msg.get("column"),
            ),
            tool=self.tool_name,
            message=msg.get("message", ""),
            cwe=cwe,
            raw_evidence={"phpcs_type": msg.get("type"), "source": source},
        )


def _classify(source: str) -> tuple[Category, str | None, Severity]:
    for prefix, category, cwe, severity in _SNIFF_MAP:
        if source.startswith(prefix):
            return category, cwe, severity
    return Category.OTHER, None, Severity.LOW
