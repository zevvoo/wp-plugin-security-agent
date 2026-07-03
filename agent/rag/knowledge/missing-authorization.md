---
title: WordPress Authorization for AJAX and REST
trust: trusted
category: Missing Authorization
cwe: CWE-862
---

Missing authorization means a sensitive action is reachable without the required
privileges. WordPress attack surfaces to check:

- AJAX: `add_action('wp_ajax_{action}', ...)` runs for logged-in users;
  `add_action('wp_ajax_nopriv_{action}', ...)` runs for UNAUTHENTICATED users.
  A `nopriv` handler that writes options/meta or performs privileged work with
  no capability or nonce check is a serious Missing Authorization / CSRF issue.
- REST: `register_rest_route()` must set a real `permission_callback`. Using
  `__return_true` (or omitting it on older WordPress) exposes the route to
  everyone. Enforce `current_user_can()` inside the permission callback.
- Admin pages: `add_menu_page`/`add_submenu_page` take a capability; `'read'`
  allows any subscriber, `'manage_options'` restricts to admins.

Determine the attack surface: unauthenticated, subscriber, or admin-only. The
same sink is high impact when reachable unauthenticated and low when gated by
`current_user_can('manage_options')`.

Safe REST pattern:

    register_rest_route( 'my/v1', '/export', array(
        'methods'             => 'GET',
        'callback'            => 'my_export',
        'permission_callback' => function () { return current_user_can( 'manage_options' ); },
    ) );

Maps to CWE-862 and OWASP A01:2021 Broken Access Control.
