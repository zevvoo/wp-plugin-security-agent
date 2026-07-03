---
title: WordPress XSS and Output Escaping
trust: trusted
category: Reflected XSS
cwe: CWE-79
---

Cross-site scripting happens when dynamic data is written into a page without
being escaped for its output context. In WordPress, escape at the point of
output using the context-appropriate function:

- `esc_html()` — text inside HTML element content.
- `esc_attr()` — values inside an HTML attribute.
- `esc_url()` — URLs in href/src.
- `esc_js()` — inline JavaScript strings.
- `esc_textarea()` — textarea content.
- `wp_kses_post()` / `wp_kses()` — when limited HTML must be allowed.

Sanitizing on input (e.g. `sanitize_text_field`) is not a substitute for
escaping on output. Reflected XSS echoes request data directly
(`echo $_GET['x']`); stored XSS persists attacker HTML (e.g. in post meta) that
later executes for viewers. A value wrapped in a real escaper — including a
custom wrapper that calls `htmlentities()`/`htmlspecialchars()` with
`ENT_QUOTES` — is not vulnerable in that context.

Safe pattern:

    $name = isset( $_GET['name'] ) ? sanitize_text_field( wp_unslash( $_GET['name'] ) ) : '';
    echo esc_html( $name );

Maps to CWE-79 and OWASP A03:2021 Injection.
