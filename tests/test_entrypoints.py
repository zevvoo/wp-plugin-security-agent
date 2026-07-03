"""Tests for entrypoint extraction, guard detection, and finding linking."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent.findings.schema import (
    Category,
    Confidence,
    Finding,
    Location,
    Severity,
    ToolName,
)
from agent.wordpress.entrypoint_extractor import EntrypointExtractor, resolve_callback
from agent.wordpress.entrypoint_findings import generate_entrypoint_findings
from agent.wordpress.linker import link_findings
from agent.wordpress.php_index import PhpSourceIndex
from agent.wordpress.security_model import analyze_body

FIXTURE = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "vulnerable-plugins"
    / "entrypoints-demo"
)


@pytest.fixture
def index() -> PhpSourceIndex:
    return PhpSourceIndex.build(FIXTURE, ["entrypoints-demo.php"])


@pytest.fixture
def entrypoints(index):
    return EntrypointExtractor(index).extract()


def _by_type(eps, t):
    return [e for e in eps if e.type == t]


# ---- PHP index --------------------------------------------------------------


def test_index_finds_functions(index):
    assert "ep_export" in index.by_name
    assert "ep_save" in index.by_name
    ep_export = index.by_name["ep_export"][0]
    assert "update_option" in ep_export.body


def test_containing_maps_line_to_function(index):
    fn = index.by_name["ep_export"][0]
    inside = fn.start_line + 1
    assert index.containing("entrypoints-demo.php", inside).name == "ep_export"


# ---- Guard analysis ---------------------------------------------------------


def test_guard_analysis_detects_nonce_and_capability(index):
    a = analyze_body(index.by_name["ep_save"][0].body)
    assert a.has_nonce
    assert a.has_capability
    assert a.is_guarded
    assert "sanitize_text_field" in a.sanitizers


def test_guard_analysis_unguarded_handler(index):
    a = analyze_body(index.by_name["ep_export"][0].body)
    assert not a.is_guarded


def test_nonce_alone_is_not_authorization():
    """A bare nonce is CSRF protection, not authorization (has_authorization=False)."""
    nonce_only = analyze_body("check_ajax_referer('x','n'); update_option($k, $v);")
    assert nonce_only.is_guarded  # a guard *exists*
    assert not nonce_only.has_authorization  # ...but it does not authorize
    real_auth = analyze_body("if (!current_user_can('manage_options')) return; update_option($k,$v);")
    assert real_auth.has_authorization


# ---- Unauthenticated entrypoint findings ------------------------------------


def _index_from(tmp_path, php: str) -> PhpSourceIndex:
    (tmp_path / "p.php").write_text("<?php\n" + php)
    return PhpSourceIndex.build(tmp_path, ["p.php"])


_NONCE_ONLY_NOPRIV = """
add_action('wp_ajax_nopriv_demo', 'demo_cb');
function demo_cb() {
    check_ajax_referer('demo', 'security');   // nonce present, but NO capability/login
    $name = sanitize_key($_POST['name']);
    update_option($name, $_POST['value']);
}
"""


def test_unauth_handler_with_nonce_only_is_flagged(tmp_path):
    """nopriv handler guarded only by a nonce still reaches a sensitive sink ->
    Missing Authorization (regression for the CVE-2018-19207-class miss)."""
    index = _index_from(tmp_path, _NONCE_ONLY_NOPRIV)
    eps = EntrypointExtractor(index).extract()
    findings = generate_entrypoint_findings(eps, index)
    assert findings, "nonce-only unauth handler should be flagged"
    assert any(f.rule_id == "WP-ENTRYPOINT-UNAUTH-SENSITIVE" for f in findings)


def test_unauth_handler_with_capability_is_not_flagged(tmp_path):
    """Adding a real capability check suppresses the finding (no noise)."""
    guarded = _NONCE_ONLY_NOPRIV.replace(
        "check_ajax_referer('demo', 'security');   // nonce present, but NO capability/login",
        "if (!current_user_can('manage_options')) wp_die();",
    )
    index = _index_from(tmp_path, guarded)
    eps = EntrypointExtractor(index).extract()
    findings = generate_entrypoint_findings(eps, index)
    assert not findings, "a real capability check should suppress the finding"


# ---- Callback resolution ----------------------------------------------------


def test_resolve_callback_variants():
    assert resolve_callback("'handler'").func_name == "handler"
    assert resolve_callback("array($this, 'method')").func_name == "method"
    assert resolve_callback("[__CLASS__, 'do_it']").func_name == "do_it"
    assert resolve_callback("__return_true").kind == "special"
    closure = resolve_callback("function () { return current_user_can('x'); }")
    assert closure.kind == "closure"
    assert "current_user_can" in closure.inline_body


# ---- AJAX -------------------------------------------------------------------


def test_ajax_nopriv_is_public_and_unguarded(entrypoints):
    ajax = _by_type(entrypoints, "ajax")
    nopriv = [e for e in ajax if "nopriv" in e.identifier]
    assert nopriv, "expected a wp_ajax_nopriv_* entrypoint"
    ep = nopriv[0]
    assert ep.public is True
    assert ep.callback == "ep_export"
    assert not (ep.has_nonce_check or ep.has_capability_check)


def test_ajax_authenticated_handler_is_guarded(entrypoints):
    ajax = _by_type(entrypoints, "ajax")
    save = [e for e in ajax if e.identifier == "wp_ajax_ep_save"]
    assert save
    assert save[0].public is False
    assert save[0].has_nonce_check
    assert save[0].has_capability_check


# ---- REST -------------------------------------------------------------------


def test_rest_open_route_is_public(entrypoints):
    rest = _by_type(entrypoints, "rest")
    open_route = [e for e in rest if e.identifier.endswith("/open")]
    assert open_route
    assert open_route[0].public is True
    assert open_route[0].permission_callback == "__return_true"


def test_rest_secure_route_not_public(entrypoints):
    rest = _by_type(entrypoints, "rest")
    secure = [e for e in rest if e.identifier.endswith("/secure")]
    assert secure
    # permission_callback closure calls current_user_can -> not public.
    assert secure[0].public is False


# ---- Shortcode + admin ------------------------------------------------------


def test_shortcode_extracted(entrypoints):
    sc = _by_type(entrypoints, "shortcode")
    assert any(e.identifier == "ep_box" for e in sc)


def test_admin_pages_extracted_with_capability(entrypoints):
    admin = _by_type(entrypoints, "admin_page")
    slugs = {e.identifier: e for e in admin}
    assert "ep-admin" in slugs
    assert slugs["ep-admin"].capability == "read"
    assert slugs["ep-sub"].capability == "manage_options"


# ---- Linker -----------------------------------------------------------------


def _finding_in(index, func_name, category, severity=Severity.MEDIUM, confidence=Confidence.MEDIUM):
    fn = index.by_name[func_name][0]
    return Finding(
        rule_id=f"test-{func_name}",
        title="t",
        category=category,
        severity=severity,
        confidence=confidence,
        location=Location(file="entrypoints-demo.php", line=fn.start_line + 1),
        tool=ToolName.SEMGREP,
    )


def test_linker_escalates_unauthenticated_finding(index, entrypoints):
    finding = _finding_in(
        index, "ep_export", Category.ARBITRARY_OPTION_UPDATE, Severity.MEDIUM
    )
    link_findings([finding], index, entrypoints)
    assert finding.entrypoint == "ajax:wp_ajax_nopriv_ep_export"
    assert finding.confidence is Confidence.HIGH
    assert finding.severity is Severity.HIGH  # bumped: public + unguarded writer
    assert "context_adjustment" in finding.raw_evidence


def test_linker_downgrades_guarded_csrf(index, entrypoints):
    finding = _finding_in(index, "ep_save", Category.CSRF, Severity.HIGH)
    link_findings([finding], index, entrypoints)
    # Nonce check present in handler -> likely false positive.
    assert finding.confidence is Confidence.LOW
    assert any(
        "nonce" in r.lower() for r in finding.raw_evidence.get("context_adjustment", [])
    )


def test_linker_downgrades_guarded_authorization(index, entrypoints):
    finding = _finding_in(index, "ep_save", Category.ARBITRARY_OPTION_UPDATE)
    link_findings([finding], index, entrypoints)
    assert finding.confidence is Confidence.LOW
    assert finding.severity is Severity.LOW  # FP-reduction lowers severity too


# ---- Entrypoint-based finding generation -----------------------------------


def test_generator_flags_unauth_sensitive_handler(index, entrypoints):
    findings = generate_entrypoint_findings(entrypoints, index)
    # ep_export is public (nopriv), unguarded, and calls update_option().
    export = [f for f in findings if f.raw_evidence["entrypoint"]["callback"] == "ep_export"]
    assert export, "expected a generated finding for the unauthenticated writer"
    f = export[0]
    assert f.category is Category.MISSING_AUTHORIZATION
    assert f.severity is Severity.HIGH
    assert f.confidence is Confidence.HIGH
    assert f.tool is ToolName.WP_CONTEXT
    assert "update_option" in f.sink


def test_generator_ignores_guarded_handler(index, entrypoints):
    findings = generate_entrypoint_findings(entrypoints, index)
    # ep_save is guarded (nonce + capability) -> must NOT be flagged.
    assert all(
        f.raw_evidence["entrypoint"]["callback"] != "ep_save" for f in findings
    )


def test_generator_ignores_authenticated_only_entrypoint(index, entrypoints):
    findings = generate_entrypoint_findings(entrypoints, index)
    # ep_rest_secure has a real permission_callback -> not public -> not flagged.
    assert all(
        f.raw_evidence["entrypoint"]["callback"] != "ep_rest_secure" for f in findings
    )
