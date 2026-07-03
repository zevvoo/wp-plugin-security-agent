"""Extract WordPress execution entrypoints and grade their attack surface.

Detects the attack surfaces from design section 5.3:

  * AJAX actions       (``add_action('wp_ajax_*' | 'wp_ajax_nopriv_*', cb)``)
  * REST routes        (``register_rest_route(ns, route, [...])``)
  * Shortcodes         (``add_shortcode('tag', cb)``)
  * Admin pages        (``add_menu_page`` / ``add_submenu_page`` / ...)

For each entrypoint it resolves the callback (string, ``[$this, 'method']``,
closure, or ``__return_*``), analyzes the callback body for guards, and marks
whether the surface is reachable by *unauthenticated* users (``public``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from agent.wordpress.php_index import PhpSourceIndex
from agent.wordpress.php_text import (
    find_block_end,
    iter_calls,
    line_at,
    skip_noncode,
    unquote,
)
from agent.wordpress.security_model import GuardAnalysis, analyze_body

# Callbacks with well-known semantics.
_SPECIAL_CALLBACKS = {
    "__return_true": True,
    "__return_false": False,
    "__return_null": None,
    "__return_zero": None,
    "__return_empty_array": None,
    "__return_empty_string": None,
}

# Admin-page registration functions -> argument positions (0-based).
# Signatures share: (..., capability, menu_slug, callback, ...).
_ADMIN_MENU = {"capability": 2, "slug": 3, "callback": 4}
_ADMIN_SUBMENU = {"capability": 3, "slug": 4, "callback": 5}
_ADMIN_PAGE_FUNCS = {
    "add_menu_page": _ADMIN_MENU,
    "add_submenu_page": _ADMIN_SUBMENU,
    "add_options_page": _ADMIN_MENU,
    "add_management_page": _ADMIN_MENU,
    "add_theme_page": _ADMIN_MENU,
    "add_plugins_page": _ADMIN_MENU,
    "add_users_page": _ADMIN_MENU,
    "add_dashboard_page": _ADMIN_MENU,
    "add_posts_page": _ADMIN_MENU,
    "add_media_page": _ADMIN_MENU,
    "add_comments_page": _ADMIN_MENU,
}


@dataclass
class CallbackRef:
    raw: str
    kind: str  # string | method | closure | special | unknown
    func_name: str | None = None
    inline_body: str | None = None
    display: str = ""


@dataclass
class Entrypoint:
    type: str  # ajax | rest | shortcode | admin_page
    identifier: str  # hook / route / tag / menu slug
    callback: str  # resolved callback display name
    file: str
    line: int
    public: bool  # reachable by an unauthenticated user
    authenticated: bool | None = None  # for ajax: requires login?
    permission_callback: str | None = None
    capability: str | None = None
    has_nonce_check: bool = False
    has_capability_check: bool = False
    guards: list[str] = field(default_factory=list)
    sanitizers: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "identifier": self.identifier,
            "callback": self.callback,
            "file": self.file,
            "line": self.line,
            "public": self.public,
            "authenticated": self.authenticated,
            "permission_callback": self.permission_callback,
            "capability": self.capability,
            "has_nonce_check": self.has_nonce_check,
            "has_capability_check": self.has_capability_check,
            "guards": self.guards,
            "sanitizers": self.sanitizers,
        }


class EntrypointExtractor:
    def __init__(self, index: PhpSourceIndex) -> None:
        self.index = index

    def extract(self) -> list[Entrypoint]:
        entrypoints: list[Entrypoint] = []
        for rel, text in self.index.files.items():
            entrypoints += self._extract_ajax(text, rel)
            entrypoints += self._extract_rest(text, rel)
            entrypoints += self._extract_shortcode(text, rel)
            entrypoints += self._extract_admin(text, rel)
        return entrypoints

    # ---- AJAX -------------------------------------------------------------

    def _extract_ajax(self, text: str, rel: str) -> list[Entrypoint]:
        out: list[Entrypoint] = []
        for start, args, _ in iter_calls(text, "add_action"):
            if len(args) < 2:
                continue
            hook = unquote(args[0])
            if not hook.startswith("wp_ajax_"):
                continue
            nopriv = hook.startswith("wp_ajax_nopriv_")
            ref, analysis = self._resolve(args[1])
            out.append(
                Entrypoint(
                    type="ajax",
                    identifier=hook,
                    callback=ref.display,
                    file=rel,
                    line=line_at(text, start),
                    public=nopriv,  # nopriv => unauthenticated access
                    authenticated=(False if nopriv else True),
                    has_nonce_check=analysis.has_nonce,
                    has_capability_check=analysis.has_capability,
                    guards=analysis.guards,
                    sanitizers=analysis.sanitizers,
                )
            )
        return out

    # ---- REST -------------------------------------------------------------

    def _extract_rest(self, text: str, rel: str) -> list[Entrypoint]:
        out: list[Entrypoint] = []
        for start, args, _ in iter_calls(text, "register_rest_route"):
            if len(args) < 2:
                continue
            namespace = unquote(args[0])
            route = unquote(args[1]) if len(args) > 1 else ""
            identifier = "/" + namespace.strip("/") + "/" + route.strip("/")
            options = args[2] if len(args) > 2 else ""

            perm = _extract_assoc(options, "permission_callback")
            cb = _extract_assoc(options, "callback")

            public, perm_display = self._rest_public(perm)
            ref, analysis = self._resolve(cb) if cb else (_unknown(cb or ""), GuardAnalysis())

            out.append(
                Entrypoint(
                    type="rest",
                    identifier=identifier,
                    callback=ref.display,
                    file=rel,
                    line=line_at(text, start),
                    public=public,
                    permission_callback=perm_display,
                    has_nonce_check=analysis.has_nonce,
                    has_capability_check=analysis.has_capability,
                    guards=analysis.guards,
                    sanitizers=analysis.sanitizers,
                )
            )
        return out

    def _rest_public(self, perm: str | None) -> tuple[bool, str | None]:
        if perm is None:
            return True, None  # missing permission_callback => open on old WP
        unq = unquote(perm)
        if unq == "__return_true":
            return True, "__return_true"
        if unq == "__return_false":
            return False, "__return_false"
        _, analysis = self._resolve(perm)
        # A real capability/login check in the permission callback => not public.
        return (not analysis.is_guarded), unq[:60]

    # ---- Shortcodes -------------------------------------------------------

    def _extract_shortcode(self, text: str, rel: str) -> list[Entrypoint]:
        out: list[Entrypoint] = []
        for start, args, _ in iter_calls(text, "add_shortcode"):
            if len(args) < 2:
                continue
            ref, analysis = self._resolve(args[1])
            out.append(
                Entrypoint(
                    type="shortcode",
                    identifier=unquote(args[0]),
                    callback=ref.display,
                    file=rel,
                    line=line_at(text, start),
                    public=True,  # shortcode output is rendered to any visitor
                    guards=analysis.guards,
                    sanitizers=analysis.sanitizers,
                    has_nonce_check=analysis.has_nonce,
                    has_capability_check=analysis.has_capability,
                )
            )
        return out

    # ---- Admin pages ------------------------------------------------------

    def _extract_admin(self, text: str, rel: str) -> list[Entrypoint]:
        out: list[Entrypoint] = []
        for func, pos in _ADMIN_PAGE_FUNCS.items():
            for start, args, _ in iter_calls(text, func):
                cap = _arg(args, pos["capability"])
                slug = _arg(args, pos["slug"])
                cb = _arg(args, pos["callback"])
                ref, analysis = self._resolve(cb) if cb else (_unknown(""), GuardAnalysis())
                out.append(
                    Entrypoint(
                        type="admin_page",
                        identifier=unquote(slug) if slug else "(unknown)",
                        callback=ref.display,
                        file=rel,
                        line=line_at(text, start),
                        public=False,  # requires being logged into wp-admin
                        capability=unquote(cap) if cap else None,
                        guards=analysis.guards,
                        sanitizers=analysis.sanitizers,
                        has_nonce_check=analysis.has_nonce,
                        has_capability_check=analysis.has_capability,
                    )
                )
        return out

    # ---- callback resolution ---------------------------------------------

    def _resolve(self, expr: str) -> tuple[CallbackRef, GuardAnalysis]:
        ref = resolve_callback(expr)
        body: str | None = None
        if ref.kind == "closure":
            body = ref.inline_body
        elif ref.func_name:
            body = self.index.body_of(ref.func_name)
        return ref, analyze_body(body)


# --- module-level helpers ----------------------------------------------------


def _arg(args: list[str], idx: int) -> str | None:
    return args[idx] if 0 <= idx < len(args) else None


def _unknown(expr: str) -> CallbackRef:
    return CallbackRef(raw=expr, kind="unknown", display=expr[:40] or "(unknown)")


_QUOTED_TOKEN = re.compile(r"""["']([A-Za-z_][A-Za-z0-9_]*)["']""")


def resolve_callback(expr: str) -> CallbackRef:
    """Resolve a PHP callable expression to a name / inline body."""
    e = expr.strip()
    if not e:
        return _unknown(e)

    if e in _SPECIAL_CALLBACKS:
        return CallbackRef(raw=e, kind="special", func_name=None, display=e)

    # String literal: 'func' or 'Class::method'
    if e[0] in "'\"":
        name = unquote(e)
        if "::" in name:
            name = name.split("::")[-1]
        return CallbackRef(raw=e, kind="string", func_name=name, display=name)

    # array($this, 'method') or [__CLASS__, 'method']
    if e.startswith("array(") or e.startswith("["):
        tokens = _QUOTED_TOKEN.findall(e)
        name = tokens[-1] if tokens else None
        return CallbackRef(
            raw=e, kind="method", func_name=name, display=name or "<method>"
        )

    # Closures: function (...) {...}  /  static function (...) {...}
    if e.startswith("function") or e.startswith("static function"):
        brace = e.find("{")
        if brace != -1:
            end = find_block_end(e, brace)
            body = e[brace:end] if end != -1 else e[brace:]
        else:
            body = e
        return CallbackRef(raw=e, kind="closure", inline_body=body, display="<closure>")

    # Arrow functions: fn(...) => expr
    if e.startswith("fn(") or e.startswith("fn ") or e.startswith("static fn"):
        arrow = e.find("=>")
        body = e[arrow + 2 :] if arrow != -1 else e
        return CallbackRef(raw=e, kind="closure", inline_body=body, display="<arrow>")

    return _unknown(e)


def _extract_assoc(array_text: str, key: str) -> str | None:
    """Extract the value for ``'key' => value`` from a PHP array literal.

    Returns the raw value text (a string literal, function name, closure, ...),
    trimmed, or ``None`` if the key is absent.
    """
    m = re.search(r"""["']""" + re.escape(key) + r"""["']\s*=>\s*""", array_text)
    if not m:
        return None
    i = m.end()
    n = len(array_text)
    start = i
    depth = 0
    while i < n:
        j = skip_noncode(array_text, i)
        if j != i:
            i = j
            continue
        c = array_text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif c == "," and depth == 0:
            break
        i += 1
    return array_text[start:i].strip() or None
