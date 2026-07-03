---
title: WordPress CSRF Protection with Nonces
trust: trusted
category: CSRF
cwe: CWE-352
---

Cross-site request forgery tricks an authenticated user's browser into sending a
state-changing request. WordPress defends against CSRF with nonces — tokens tied
to an action and user.

Verify a nonce on every state-changing request:

- `check_ajax_referer( 'action', 'nonce' )` for admin-ajax handlers.
- `check_admin_referer( 'action' )` for admin form submissions.
- `wp_verify_nonce( $_POST['nonce'], 'action' )` for manual checks.

Generate the token with `wp_create_nonce( 'action' )` or `wp_nonce_field()`.
A nonce check alone is not authorization — pair it with a capability check
(`current_user_can`). If a handler that processes `$_POST`/`$_REQUEST` and
performs a write already calls one of the nonce functions, the CSRF risk is
mitigated and a "missing nonce" finding is likely a false positive.

Safe pattern:

    check_ajax_referer( 'my_action', 'nonce' );
    if ( ! current_user_can( 'manage_options' ) ) {
        wp_send_json_error( 'forbidden', 403 );
    }

Maps to CWE-352 and OWASP A01:2021 Broken Access Control.
