"""Link normalized findings to their WordPress context.

For each finding this:

  1. Finds the enclosing function (via :class:`PhpSourceIndex`).
  2. Records the guards/sanitizers actually present in that function.
  3. Ties the finding to an entrypoint whose callback is that function, and
     records whether the surface is unauthenticated.
  4. Adjusts confidence/severity:
     - **down** when a guard the rule looks for is actually present
       (false-positive reduction — the design's primary risk), and
     - **up** when the finding sits in an unauthenticated, unguarded entrypoint
       (a genuinely reachable attack surface).

Adjustments are conservative and always leave a human-readable reason in
``finding.raw_evidence['context_adjustment']``.
"""

from __future__ import annotations

from agent.findings.schema import Category, Confidence, Finding, Severity
from agent.wordpress.entrypoint_extractor import Entrypoint
from agent.wordpress.php_index import PhpSourceIndex
from agent.wordpress.security_model import GuardAnalysis, analyze_body

# Categories whose risk materially increases on an unauthenticated surface.
_ESCALATE = {
    Category.MISSING_AUTHORIZATION,
    Category.CSRF,
    Category.ARBITRARY_OPTION_UPDATE,
    Category.SQL_INJECTION,
    Category.REFLECTED_XSS,
    Category.SSRF,
    Category.UNSAFE_DESERIALIZATION,
    Category.LOCAL_FILE_INCLUSION,
    Category.PATH_TRAVERSAL,
    Category.ARBITRARY_FILE_UPLOAD,
}

# Categories that can be raised to HIGH severity when reachable unauthenticated.
_SEVERITY_BUMP = {
    Category.MISSING_AUTHORIZATION,
    Category.SQL_INJECTION,
    Category.ARBITRARY_OPTION_UPDATE,
    Category.UNSAFE_DESERIALIZATION,
    Category.LOCAL_FILE_INCLUSION,
}


def link_findings(
    findings: list[Finding],
    index: PhpSourceIndex,
    entrypoints: list[Entrypoint],
) -> list[Finding]:
    ep_by_callback: dict[str, list[Entrypoint]] = {}
    for ep in entrypoints:
        if ep.callback and not ep.callback.startswith("<"):
            ep_by_callback.setdefault(ep.callback, []).append(ep)

    analysis_cache: dict[tuple[str, int], GuardAnalysis] = {}

    for finding in findings:
        fn = index.containing(finding.location.file, finding.location.line)
        if fn is None:
            continue

        key = (fn.file, fn.start_line)
        analysis = analysis_cache.get(key)
        if analysis is None:
            analysis = analyze_body(fn.body)
            analysis_cache[key] = analysis

        finding.guards = analysis.guards
        finding.sanitizers = analysis.sanitizers

        # Prefer a public entrypoint if this function backs several.
        eps = ep_by_callback.get(fn.name, [])
        ep = _pick_entrypoint(eps)
        if ep is not None:
            finding.entrypoint = f"{ep.type}:{ep.identifier}"
            finding.raw_evidence["entrypoint"] = ep.to_dict()

        _adjust(finding, analysis, ep)

    return findings


def _pick_entrypoint(eps: list[Entrypoint]) -> Entrypoint | None:
    if not eps:
        return None
    # A public/unauthenticated surface is the most security-relevant.
    for ep in eps:
        if ep.public:
            return ep
    return eps[0]


def _adjust(finding: Finding, analysis: GuardAnalysis, ep: Entrypoint | None) -> None:
    reasons: list[str] = []

    # --- False-positive reduction -----------------------------------------
    # When the guard the rule looks for is actually present, mark the finding as
    # a likely false positive: drop confidence AND severity so it no longer
    # pollutes the executive summary or fails CI, while staying visible for
    # human/LLM review.
    if finding.category is Category.CSRF and analysis.has_nonce:
        reasons.append(
            "Nonce verification is present in the handler; the CSRF finding is "
            "likely a false positive."
        )
        finding.confidence = Confidence.LOW
        finding.severity = Severity.LOW

    if (
        finding.category in (Category.MISSING_AUTHORIZATION, Category.ARBITRARY_OPTION_UPDATE)
        and analysis.has_capability
    ):
        reasons.append(
            "A capability check is present in the handler; the authorization "
            "finding is likely a false positive."
        )
        finding.confidence = Confidence.LOW
        finding.severity = Severity.LOW

    # --- Attack-surface escalation ----------------------------------------
    if (
        ep is not None
        and ep.public
        and not analysis.is_guarded
        and finding.category in _ESCALATE
    ):
        reasons.append(
            f'Reachable via unauthenticated {ep.type} entrypoint "{ep.identifier}" '
            f"with no nonce or capability guard."
        )
        finding.confidence = Confidence.HIGH
        if (
            finding.category in _SEVERITY_BUMP
            and finding.severity.rank < Severity.HIGH.rank
        ):
            finding.severity = Severity.HIGH

    if reasons:
        finding.raw_evidence["context_adjustment"] = reasons
