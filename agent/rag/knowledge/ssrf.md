---
title: WordPress SSRF via wp_remote_* 
trust: trusted
category: SSRF
cwe: CWE-918
---

Server-side request forgery lets an attacker make the server issue HTTP requests
to destinations of their choosing — internal services, link-local metadata
endpoints (169.254.169.254), or private ranges. In WordPress this happens when a
user-controlled URL flows into `wp_remote_get()`, `wp_remote_post()`, or
`wp_remote_request()`.

Defenses: validate the destination host against an allowlist of expected hosts
and schemes; reject private/loopback/link-local addresses; prefer
`wp_safe_remote_get()`, which blocks requests to non-routable hosts.

Safe pattern:

    $url  = esc_url_raw( wp_unslash( $_GET['url'] ) );
    $host = wp_parse_url( $url, PHP_URL_HOST );
    if ( ! in_array( $host, array( 'api.example.com' ), true ) ) {
        wp_die( 'Disallowed host' );
    }
    $resp = wp_safe_remote_get( $url );

Maps to CWE-918 and OWASP A10:2021 Server-Side Request Forgery.
