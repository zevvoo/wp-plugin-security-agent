"""Generate findings from WordPress entrypoint analysis.

This complements the Semgrep rule pack with findings that are *structurally*
reliable to determine and that pattern matching handles poorly:

  * An **unauthenticated** entrypoint (``wp_ajax_nopriv_*``, an open REST route)
    whose handler performs a **sensitive operation** (option write, user/post
    write, deserialization, filesystem/command/HTTP sink) with **no nonce,
    capability, or login guard** is a Missing Authorization vulnerability.

Determining "does this handler have a nonce/capability check?" via brace-accurate
whole-function analysis is far more reliable than a Semgrep ``pattern-not``,
which is why this replaces the previous ``wp-ajax-handler-missing-nonce-check``
rule (that rule produced false positives on guarded real-world handlers).
"""

from __future__ import annotations

from agent.findings.schema import (
    Category,
    Confidence,
    Finding,
    Location,
    Severity,
    ToolName,
)
from agent.wordpress.entrypoint_extractor import Entrypoint
from agent.wordpress.php_index import PhpSourceIndex
from agent.wordpress.security_model import (
    SENSITIVE_SINKS,
    analyze_body,
    called_functions,
    sink_category_hint,
)


def generate_entrypoint_findings(
    entrypoints: list[Entrypoint],
    index: PhpSourceIndex,
) -> list[Finding]:
    findings: list[Finding] = []
    for ep in entrypoints:
        if not ep.public:
            continue  # only unauthenticated surfaces are reliably reportable here
        defs = index.by_name.get(ep.callback)
        if not defs:
            continue  # closure / dynamic / cross-file-unresolved callback

        fn = defs[0]
        analysis = analyze_body(fn.body)
        if analysis.has_authorization:
            # A real authorization guard (current_user_can / is_user_logged_in) is
            # present -> not this bug. A bare nonce does NOT suppress: on an
            # unauthenticated endpoint it cannot authorize (an attacker fetches a
            # fresh one — cf. CVE-2018-19207). See GuardAnalysis.has_authorization.
            continue

        sinks = sorted(called_functions(fn.body) & SENSITIVE_SINKS)
        if not sinks:
            continue  # handler does nothing sensitive -> don't invent a finding

        sink = sinks[0]
        category = _category_for(sink)
        line = fn.line_of(sink)

        findings.append(
            Finding(
                rule_id="WP-ENTRYPOINT-UNAUTH-SENSITIVE",
                title=f"Unauthenticated {ep.type} endpoint performs a sensitive operation",
                category=category,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                location=Location(
                    file=fn.file,
                    line=line,
                    snippet=f"{sink}(...) in {ep.callback}()",
                ),
                tool=ToolName.WP_CONTEXT,
                message=(
                    f'The {ep.type} entrypoint "{ep.identifier}" is reachable by '
                    f"unauthenticated users and its handler {ep.callback}() calls "
                    f"{sink}() with no capability or login check"
                    + (
                        " (a nonce is present but does not authorize a public "
                        "endpoint — an attacker can fetch a valid one)"
                        if analysis.has_nonce
                        else ""
                    )
                    + ". Add a real current_user_can()/is_user_logged_in() check "
                    "(AJAX) or permission_callback (REST) before performing this "
                    "operation."
                ),
                entrypoint=f"{ep.type}:{ep.identifier}",
                sink=f"{sink}()",
                cwe="CWE-862",
                owasp="A01:2021 - Broken Access Control",
                raw_evidence={
                    "entrypoint": ep.to_dict(),
                    "sensitive_sinks": sinks,
                },
            )
        )
    return findings


def _category_for(sink: str) -> Category:
    hint = sink_category_hint(sink)
    if hint:
        return Category.from_any(hint)
    return Category.MISSING_AUTHORIZATION
