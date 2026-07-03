"""Scan pipeline orchestrator.

Wires the ingestion, classification, metadata, and static-analysis layers into
a single ``run_scan`` entrypoint. This is the analysis order from the design
document (section 16):

    1. Ingest plugin
    2. Parse metadata
    3. Classify files
    4. Run static tools (Semgrep in this increment)
    5. Normalize + deduplicate findings

WordPress context extraction (entrypoints), LLM review, RAG, and report
generation are added in later increments; the pipeline is structured so those
stages slot in without reshaping the existing flow.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent.config import Config
from agent.analysis.semgrep_runner import SemgrepRunner
from agent.analysis.tool_runner import ToolResult
from agent.findings.deduplicator import deduplicate
from agent.findings.schema import Finding, ToolName
from agent.ingestion.file_classifier import ClassifiedFiles, FileClassifier
from agent.ingestion.metadata_parser import PluginMetadata, parse_plugin_metadata
from agent.ingestion.plugin_ingestor import IngestResult, PluginIngestor
from agent.wordpress.entrypoint_extractor import Entrypoint, EntrypointExtractor
from agent.wordpress.entrypoint_findings import generate_entrypoint_findings
from agent.wordpress.linker import link_findings
from agent.wordpress.php_index import PhpSourceIndex


@dataclass
class ScanResult:
    """Complete output of a single scan."""

    scan_id: str
    input_type: str
    plugin_root: Path
    metadata: PluginMetadata
    classified: ClassifiedFiles
    tool_results: list[ToolResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    entrypoints: list[Entrypoint] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        by_sev: dict[str, int] = {}
        for f in self.findings:
            by_sev[f.severity.value] = by_sev.get(f.severity.value, 0) + 1
        return {
            "scan_id": self.scan_id,
            "input_type": self.input_type,
            "plugin": self.metadata.to_dict(),
            "file_counts": self.classified.counts(),
            "num_findings": len(self.findings),
            "findings_by_severity": by_sev,
            "num_entrypoints": len(self.entrypoints),
            "public_entrypoints": sum(1 for e in self.entrypoints if e.public),
            "entrypoints": [e.to_dict() for e in self.entrypoints],
            "tools": [t.to_dict() for t in self.tool_results],
            "warnings": self.warnings,
        }


class ScanPipeline:
    def __init__(self, config: Config | None = None) -> None:
        self.config = config or Config.load()

    def run_scan(self, source: Path, scan_id: str | None = None) -> ScanResult:
        warnings: list[str] = []

        # --- 1. Ingest -----------------------------------------------------
        ingestor = PluginIngestor(
            workspace_root=self.config.resolve_path(
                self.config.get("workspace.root", ".wp-sec-workspaces")
            ),
            keep_workspace=self.config.get("workspace.keep_workspace", True),
        )
        ingest: IngestResult = ingestor.ingest(source, scan_id=scan_id)

        # --- 2. Parse metadata --------------------------------------------
        if ingest.main_file is not None:
            metadata = parse_plugin_metadata(ingest.main_file, ingest.plugin_root)
        else:
            metadata = PluginMetadata()
            warnings.append(
                "No plugin header found; input may not be a WordPress plugin."
            )

        # --- 3. Classify files --------------------------------------------
        classifier = FileClassifier(
            ignore_dirs=self.config.get("ingestion.ignore_dirs", []),
            secret_patterns=self.config.get("ingestion.secret_files", []),
        )
        classified = classifier.classify(ingest.plugin_root)
        if classified.secrets:
            warnings.append(
                f"Excluded {len(classified.secrets)} secret file(s) from analysis: "
                + ", ".join(classified.secrets)
            )

        # --- 4. Run static tools ------------------------------------------
        tool_results: list[ToolResult] = []
        if self.config.get("analysis.semgrep.enabled", True):
            semgrep = self._build_semgrep_runner()
            result = semgrep.run(ingest.plugin_root, files=classified.php)
            tool_results.append(result)
            if result.skipped:
                warnings.append(f"Semgrep skipped: {result.skip_reason}")
        if self.config.get("analysis.phpcs.enabled", True):
            phpcs = self._build_phpcs_runner()
            result = phpcs.run(ingest.plugin_root, files=classified.php)
            tool_results.append(result)
            if result.skipped:
                warnings.append(f"PHPCS skipped: {result.skip_reason}")

        # --- 5. Collect tool findings -------------------------------------
        # phpcs (WPCS) is a noisy lint-style linter, so by default it is used
        # only to CORROBORATE findings from our precise engines, not as an
        # independent source (which would flood the results). Keep it separate.
        all_findings: list[Finding] = []
        phpcs_findings: list[Finding] = []
        for result in tool_results:
            if result.tool is ToolName.PHPCS_WPCS:
                phpcs_findings.extend(result.findings)
            else:
                all_findings.extend(result.findings)

        # --- 6. WordPress context: entrypoints, generated findings, linking
        index = PhpSourceIndex.build(ingest.plugin_root, classified.php)
        entrypoints = EntrypointExtractor(index).extract()
        # Structurally-reliable findings from entrypoint analysis (unauth + sink).
        all_findings.extend(generate_entrypoint_findings(entrypoints, index))

        # Fold in phpcs findings per the configured mode.
        phpcs_mode = self.config.get("analysis.phpcs.mode", "corroborate")
        if phpcs_findings:
            if phpcs_mode == "corroborate":
                keys = {(f.location.file, f.location.line, f.category) for f in all_findings}
                phpcs_findings = [
                    f for f in phpcs_findings
                    if (f.location.file, f.location.line, f.category) in keys
                ]
                warnings.append(
                    f"PHPCS: {len(phpcs_findings)} finding(s) corroborate existing "
                    f"findings (independent phpcs-only findings suppressed; "
                    f"set analysis.phpcs.mode=independent to keep them)."
                )
            all_findings.extend(phpcs_findings)

        # Enrich every finding with guard/entrypoint context and adjust ratings.
        link_findings(all_findings, index, entrypoints)
        # Normalize + deduplicate last, after severities settle.
        findings = deduplicate(all_findings)

        # --- 7. LLM review (opt-in): validate + enrich findings -----------
        if self.config.get("llm.enabled", False):
            warnings.extend(
                self._run_llm_review(findings, ingest.plugin_root, entrypoints, index)
            )
            findings = deduplicate(findings)  # re-sort after severity changes

        return ScanResult(
            scan_id=ingest.scan_id,
            input_type=ingest.input_type,
            plugin_root=ingest.plugin_root,
            metadata=metadata,
            classified=classified,
            tool_results=tool_results,
            findings=findings,
            entrypoints=entrypoints,
            warnings=warnings,
        )

    def _run_llm_review(
        self,
        findings: list[Finding],
        plugin_root: Path,
        entrypoints: list[Entrypoint],
        index: PhpSourceIndex,
    ) -> list[str]:
        # Imported lazily so the core pipeline has no LLM dependency.
        from agent.llm.provider import LLMError, build_provider
        from agent.llm.review_agent import LLMReviewAgent

        try:
            provider = build_provider(self.config)
        except LLMError as exc:
            return [f"LLM review skipped: {exc}"]

        retriever = None
        notes: list[str] = []
        if self.config.get("rag.enabled", False):
            try:
                from agent.rag.retriever import build_retriever

                retriever = build_retriever(self.config)
                notes.append(
                    f"RAG enabled ({retriever.embeddings.name}, "
                    f"{len(retriever.store)} knowledge chunks)."
                )
            except Exception as exc:  # noqa: BLE001 - RAG must not break the scan
                notes.append(f"RAG disabled: {exc}")

        agent = LLMReviewAgent(provider, self.config, retriever=retriever)
        return notes + agent.review(findings, plugin_root, entrypoints, index)

    def _build_phpcs_runner(self):
        from agent.analysis.phpcs_runner import PhpcsRunner

        phpcs_cfg = self.config.tool("phpcs")
        return PhpcsRunner(
            standard=self.config.get("analysis.phpcs.standard", "WordPress"),
            bin_path=phpcs_cfg.get("bin"),
            timeout_seconds=self.config.get("analysis.phpcs.timeout_seconds", 300),
        )

    def _build_semgrep_runner(self) -> SemgrepRunner:
        semgrep_cfg = self.config.tool("semgrep")
        rules_dir = self.config.resolve_path(
            semgrep_cfg.get("custom_rules_dir", "rules/semgrep")
        )
        return SemgrepRunner(
            custom_rules_dir=rules_dir,
            extra_configs=self.config.get("analysis.semgrep.extra_configs", []),
            exclude_rules=self.config.get("analysis.semgrep.exclude_rules", []),
            timeout_seconds=self.config.get("analysis.semgrep.timeout_seconds", 300),
        )
