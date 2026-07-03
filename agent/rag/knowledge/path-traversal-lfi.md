---
title: WordPress Path Traversal and File Inclusion
trust: trusted
category: Path Traversal
cwe: CWE-22
---

Path traversal and local file inclusion arise when user input controls a
filesystem path or an `include`/`require` target. Attackers use `../` sequences
or absolute paths to read, write, delete, or execute files outside the intended
directory.

Defenses:

- Sanitize file names with `sanitize_file_name()` and take `basename()`.
- Resolve with `realpath()` and verify the result stays within an intended base
  directory.
- For inclusion, never build the path from request data — map a request value to
  a fixed allowlist of known-safe files.

Safe include pattern:

    $views = array( 'list' => 'list.php', 'edit' => 'edit.php' );
    $key   = sanitize_key( $_GET['view'] );
    if ( isset( $views[ $key ] ) ) {
        require plugin_dir_path( __FILE__ ) . 'views/' . $views[ $key ];
    }

Safe read pattern:

    $base   = realpath( plugin_dir_path( __FILE__ ) . 'data' );
    $target = realpath( $base . '/' . basename( $_GET['file'] ) );
    if ( $target === false || strpos( $target, $base ) !== 0 ) { wp_die( 'Invalid path' ); }

Maps to CWE-22 / CWE-98 and OWASP A01:2021 / A03:2021.
