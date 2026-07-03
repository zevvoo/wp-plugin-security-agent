"""WordPress security model: source/sink/sanitizer/escaper/guard function sets.

Encodes the function catalogs from design section 8 and provides
:func:`analyze_body`, which inspects a function body for the presence of
authorization/CSRF guards, sanitizers, and escapers. This is the signal the
linker uses to reduce false positives and to grade attack surface.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# --- 8.5 Authorization and CSRF guards ---------------------------------------
NONCE_GUARDS = frozenset(
    {"check_ajax_referer", "check_admin_referer", "wp_verify_nonce"}
)
CAPABILITY_GUARDS = frozenset(
    {"current_user_can", "current_user_can_for_blog", "author_can", "user_can"}
)
LOGIN_GUARDS = frozenset({"is_user_logged_in"})
ALL_GUARDS = NONCE_GUARDS | CAPABILITY_GUARDS | LOGIN_GUARDS

# --- 8.3 Sanitizers ----------------------------------------------------------
SANITIZERS = frozenset(
    {
        "sanitize_text_field",
        "sanitize_textarea_field",
        "sanitize_email",
        "sanitize_key",
        "sanitize_file_name",
        "sanitize_title",
        "sanitize_html_class",
        "absint",
        "intval",
        "floatval",
        "esc_url_raw",
        "wp_kses",
        "wp_kses_post",
    }
)

# --- 8.4 Escapers ------------------------------------------------------------
ESCAPERS = frozenset(
    {
        "esc_html",
        "esc_attr",
        "esc_url",
        "esc_js",
        "esc_textarea",
        "esc_html__",
        "esc_attr__",
        "esc_html_e",
        "esc_attr_e",
        "wp_kses",
        "wp_kses_post",
    }
)

# --- 8.1 Sources / 8.2 Sinks (recorded for future dataflow reasoning) --------
SOURCE_SUPERGLOBALS = frozenset(
    {"$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES", "$_SERVER"}
)
SINKS = frozenset(
    {
        "echo",
        "print",
        "printf",
        "wp_send_json",
        "$wpdb->query",
        "include",
        "require",
        "unserialize",
        "eval",
        "wp_remote_get",
        "wp_remote_post",
        "update_option",
        "update_user_meta",
        "update_post_meta",
    }
)

# State-changing or dangerous operations. A handler that calls one of these is
# doing something sensitive; if it is also reachable unauthenticated with no
# guard, that is a structurally reliable Missing Authorization finding.
SENSITIVE_SINKS = frozenset(
    {
        # Options / metadata writes
        "update_option",
        "add_option",
        "delete_option",
        "update_user_meta",
        "update_post_meta",
        "delete_user_meta",
        "delete_post_meta",
        # Content / user writes
        "wp_insert_post",
        "wp_update_post",
        "wp_delete_post",
        "wp_insert_user",
        "wp_update_user",
        "wp_delete_user",
        "wp_create_user",
        # Deserialization / code execution
        "unserialize",
        "maybe_unserialize",
        "eval",
        "assert",
        "create_function",
        "call_user_func",
        "call_user_func_array",
        # Outbound requests (SSRF)
        "wp_remote_get",
        "wp_remote_post",
        "wp_remote_request",
        # Filesystem writes / traversal
        "file_put_contents",
        "fwrite",
        "fputs",
        "unlink",
        "rename",
        "copy",
        "move_uploaded_file",
        "mkdir",
        "rmdir",
        # OS command execution
        "system",
        "exec",
        "shell_exec",
        "passthru",
        "popen",
        "proc_open",
    }
)

# Map a sink name to the vulnerability category it most directly implies.
_SINK_CATEGORY_HINTS = {
    "unserialize": "Unsafe Deserialization",
    "maybe_unserialize": "Unsafe Deserialization",
    "wp_remote_get": "SSRF",
    "wp_remote_post": "SSRF",
    "wp_remote_request": "SSRF",
    "move_uploaded_file": "Arbitrary File Upload",
    "file_put_contents": "Arbitrary File Upload",
    "unlink": "Path Traversal",
}


def sink_category_hint(sink: str) -> str | None:
    return _SINK_CATEGORY_HINTS.get(sink)


_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")


@dataclass
class GuardAnalysis:
    """Which protective calls appear in a function body."""

    has_nonce: bool = False
    has_capability: bool = False
    has_login: bool = False
    guards: list[str] = field(default_factory=list)
    sanitizers: list[str] = field(default_factory=list)
    escapers: list[str] = field(default_factory=list)

    @property
    def is_guarded(self) -> bool:
        """True if any authorization/CSRF guard is present."""
        return self.has_nonce or self.has_capability or self.has_login

    @property
    def has_authorization(self) -> bool:
        """True if a real *authorization* guard (capability or login) is present.

        A nonce is deliberately excluded: it prevents CSRF, not privilege
        escalation. On an *unauthenticated* endpoint a nonce cannot authorize at
        all — an attacker can fetch a fresh one (exactly how CVE-2018-19207 on
        WP GDPR Compliance was exploited). Use this (not ``is_guarded``) to decide
        whether an unauth sensitive-sink handler is actually protected.
        """
        return self.has_capability or self.has_login


def called_functions(body: str) -> set[str]:
    """Return the set of function names called in a body of PHP source."""
    return {m.group(1) for m in _CALL_RE.finditer(body)}


def analyze_body(body: str | None) -> GuardAnalysis:
    """Inspect a function body for guards, sanitizers, and escapers."""
    if not body:
        return GuardAnalysis()
    names = called_functions(body)
    return GuardAnalysis(
        has_nonce=bool(names & NONCE_GUARDS),
        has_capability=bool(names & CAPABILITY_GUARDS),
        has_login=bool(names & LOGIN_GUARDS),
        guards=sorted(names & ALL_GUARDS),
        sanitizers=sorted(names & SANITIZERS),
        escapers=sorted(names & ESCAPERS),
    )
