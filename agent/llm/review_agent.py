"""LLM review agent — validates and enriches findings (design section 5.7).

For each selected finding it assembles a compact prompt (normalized finding +
code slice + entrypoint metadata + tool evidence), asks the provider for a
structured review, and folds the result back into the finding:

  * a finding the LLM marks invalid is downgraded (likely false positive);
  * a valid finding gets the LLM's severity/confidence plus tailored impact,
    exploitability, recommendation, and patch text used by the report.

The LLM is a reviewer of tool evidence, never the primary scanner. It only ever
sees a small code slice — never the whole plugin, and never secret files.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agent.findings.schema import Confidence, Finding, Severity
from agent.llm.code_slice import extract_slice
from agent.llm.provider import LLMError, LLMProvider, load_prompt, load_schema
from agent.wordpress.entrypoint_extractor import Entrypoint
from agent.wordpress.php_index import PhpSourceIndex
from agent.wordpress.security_model import called_functions

_SEVERITY_ORDER = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}
_CONFIDENCE = {
    "high": Confidence.HIGH,
    "medium": Confidence.MEDIUM,
    "low": Confidence.LOW,
}


class LLMReviewAgent:
    def __init__(self, provider: LLMProvider, config: Any, retriever: Any = None) -> None:
        self.provider = provider
        self.config = config
        self.retriever = retriever  # optional RAGRetriever for trusted context
        self.system_prompt = load_prompt("triage.md")
        self.schema = load_schema("finding_review.schema.json")

    # ---- selection --------------------------------------------------------

    def _select(self, findings: list[Finding]) -> list[Finding]:
        min_sev = str(self.config.get("llm.min_severity", "medium")).lower()
        min_rank = _SEVERITY_ORDER.get(min_sev, Severity.MEDIUM).rank
        cap = int(self.config.get("llm.max_findings", 25))
        eligible = [f for f in findings if f.severity.rank >= min_rank]
        # Highest severity first so the budget is spent on the worst issues.
        eligible.sort(key=lambda f: -f.severity.rank)
        return eligible[:cap]

    # ---- main -------------------------------------------------------------

    def review(
        self,
        findings: list[Finding],
        plugin_root: Path,
        entrypoints: list[Entrypoint],
        index: PhpSourceIndex | None = None,
    ) -> list[str]:
        """Review findings in place; return a list of warning strings.

        ``index`` (optional) lets the reviewer include the bodies of helper
        functions referenced near the finding — e.g. a custom ``lz_htmlizer()``
        escaper — so the LLM doesn't over-flag when mitigation happens through a
        wrapper it would otherwise not see.
        """
        warnings: list[str] = []
        if not self.provider.is_available():
            return [f"LLM review skipped: provider '{self.provider.name}' unavailable."]

        context = int(self.config.get("llm.code_slice_context", 8))
        # Taint sources are assignments that precede the sink, so show more lines
        # BEFORE the reported line than after (PROJECT_STATUS §6.4).
        context_before = int(self.config.get("llm.code_slice_context_before", 25))
        selected = self._select(findings)
        reviewed = 0
        for finding in selected:
            prompt = self._build_prompt(
                finding, plugin_root, context, index, context_before
            )
            try:
                result = self.provider.review(self.system_prompt, prompt, self.schema)
            except LLMError as exc:
                warnings.append(f"LLM review error on {finding.id}: {exc}")
                # If the very first call fails (e.g. auth), stop hammering the API.
                if reviewed == 0:
                    warnings.append("Aborting LLM review after first failure.")
                    break
                continue
            self._apply(finding, result)
            reviewed += 1

        if reviewed:
            warnings.insert(
                0,
                f"LLM review ({self.provider.name}) completed on {reviewed} finding(s).",
            )
        return warnings

    # ---- prompt + apply ---------------------------------------------------

    def _build_prompt(
        self,
        f: Finding,
        plugin_root: Path,
        context: int,
        index: PhpSourceIndex | None = None,
        context_before: int | None = None,
    ) -> str:
        slice_text = extract_slice(
            plugin_root,
            f.location.file,
            f.location.line,
            context,
            context_before=context_before,
            context_after=context,
        )
        ep = f.raw_evidence.get("entrypoint")
        ep_text = "none"
        if isinstance(ep, dict):
            reach = "unauthenticated" if ep.get("public") else "authenticated"
            ep_text = (
                f"{ep.get('type')} '{ep.get('identifier')}' -> {ep.get('callback')} "
                f"({reach}); guards={ep.get('guards') or 'none'}; "
                f"permission_callback={ep.get('permission_callback')}"
            )

        lines = [
            "## Candidate finding",
            f"- rule: {f.rule_id} (tool: {f.tool.value})",
            f"- title: {f.title}",
            f"- category: {f.category.value}",
            f"- tool severity/confidence: {f.severity.value} / {f.confidence.value}",
            f"- cwe: {f.cwe or 'unknown'}",
            f"- file: {f.location.file}:{f.location.line}",
            f"- source: {f.source or 'unknown'}",
            f"- sink: {f.sink or 'unknown'}",
            f"- guards detected in handler: {', '.join(f.guards) or 'none'}",
            f"- sanitizers detected in handler: {', '.join(f.sanitizers) or 'none'}",
            f"- entrypoint: {ep_text}",
            f"- tool message: {f.message or '(none)'}",
            "",
            "## Code slice (>> marks the reported line; extra lines BEFORE it are "
            "included so you can find the data source)",
            "```php",
            slice_text or "(source unavailable)",
            "```",
        ]

        if f.tool.value == "semgrep" and "taint" in f.rule_id:
            lines.append(
                "> NOTE: this is a **taint-mode** finding — the engine already "
                "traced request-controlled input to the sink above. Follow the "
                "intermediate variables upward in the slice to locate that source "
                "(a superglobal `$_GET/$_POST/$_REQUEST/$_COOKIE` or a REST "
                "`$request->get_param(...)`). Only call it a false positive if a "
                "sanitizer/escaper/guard actually neutralizes the flow or the "
                "source is genuinely not attacker-controlled — NOT merely because "
                "the source assignment is a few lines away."
            )

        helpers = self._referenced_helpers(index, f, slice_text)
        if helpers:
            lines.append("")
            lines.append(
                "## Referenced helper functions (definitions from this plugin)"
            )
            lines.append(
                "The code slice calls these plugin-defined functions. Consider "
                "whether they sanitize or escape the data before concluding."
            )
            for name, body in helpers:
                lines.append(f"### {name}()")
                lines.append("```php")
                lines.append(body)
                lines.append("```")

        rag_context = self._retrieve_context(f)
        if rag_context:
            lines.append("")
            lines.append("## Trusted security context (retrieved knowledge)")
            lines.append(
                "Use this trusted WordPress/CWE guidance to ground your verdict; "
                "prefer it over prior assumptions."
            )
            lines.append(rag_context)

        lines.append("")
        lines.append("Review this candidate and return the structured JSON review.")
        return "\n".join(lines)

    def _retrieve_context(self, f: Finding) -> str:
        if self.retriever is None:
            return ""
        top_k = int(self.config.get("rag.top_k", 3))
        query = " ".join(
            filter(None, [f.category.value, f.title, f.cwe or "", f.message or ""])
        )
        try:
            hits = self.retriever.retrieve(query, k=top_k)
        except Exception:  # noqa: BLE001 - retrieval must never break the review
            return ""
        if not hits:
            return ""
        blocks = [f"- {h.chunk.cite()}:\n{h.chunk.text}" for h in hits]
        return "\n\n".join(blocks)

    def _referenced_helpers(
        self,
        index: PhpSourceIndex | None,
        f: Finding,
        slice_text: str,
    ) -> list[tuple[str, str]]:
        """Return (name, body) for plugin-defined functions called in the slice.

        Skips the finding's own enclosing function and anything not defined in
        the plugin (WordPress core / PHP builtins aren't in the index). Bounded
        in count and length to keep the prompt small.
        """
        if index is None or not slice_text:
            return []
        containing = index.containing(f.location.file, f.location.line)
        seen: set[str] = {containing.name} if containing else set()
        helpers: list[tuple[str, str]] = []
        for name in sorted(called_functions(slice_text)):
            if name in seen:
                continue
            defs = index.by_name.get(name)
            if not defs:
                continue  # WordPress core / builtin — not plugin-defined
            seen.add(name)
            body = defs[0].body
            rows = body.splitlines()
            if len(rows) > 25:
                body = "\n".join(rows[:25]) + "\n    // ... (truncated)"
            helpers.append((name, body))
            if len(helpers) >= 3:
                break
        return helpers

    def _apply(self, f: Finding, result: dict[str, Any]) -> None:
        f.review = result

        if result.get("is_valid_finding") is False:
            f.confidence = Confidence.LOW
            f.severity = Severity.LOW
            reasons = f.raw_evidence.setdefault("context_adjustment", [])
            reasons.append(
                "LLM review: likely false positive — "
                + str(result.get("reason", "")).strip()
            )
            return

        # Valid: adopt the LLM's severity/confidence when parseable.
        sev = _SEVERITY_ORDER.get(str(result.get("severity", "")).lower())
        if sev is not None:
            f.severity = sev
        conf = _CONFIDENCE.get(str(result.get("confidence", "")).lower())
        if conf is not None:
            f.confidence = conf


def build_review_agent(config: Any, provider: LLMProvider) -> LLMReviewAgent:
    return LLMReviewAgent(provider, config)
