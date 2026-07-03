---
title: WordPress SQL Injection and $wpdb->prepare
trust: trusted
category: SQL Injection
cwe: CWE-89
---

SQL injection occurs when untrusted input is concatenated or interpolated into a
database query. In WordPress, all custom queries go through the `$wpdb` object
(`$wpdb->query`, `get_results`, `get_var`, `get_row`, `get_col`).

The correct defense is `$wpdb->prepare()` with placeholders: `%s` for strings,
`%d` for integers, `%f` for floats. Never place a raw variable inside the query
string. Table and column identifiers cannot be parameterized — validate them
against an allowlist or cast them (e.g. `absint()`), and interpolate only after
validation. `$wpdb->prefix` and `$wpdb->users`/`$wpdb->posts` are safe to
interpolate because they are not attacker-controlled.

Safe pattern:

    $id  = absint( $_GET['id'] );
    $row = $wpdb->get_row(
        $wpdb->prepare( "SELECT * FROM {$wpdb->users} WHERE ID = %d", $id )
    );

`esc_sql()` escapes a value for use in a query but is weaker than `prepare()`;
prefer `prepare()`. Maps to CWE-89 and OWASP A03:2021 Injection.
