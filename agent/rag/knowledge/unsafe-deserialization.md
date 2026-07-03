---
title: WordPress Unsafe Deserialization
trust: trusted
category: Unsafe Deserialization
cwe: CWE-502
---

Calling `unserialize()` (or `maybe_unserialize()`) on attacker-controlled input
enables PHP Object Injection: the attacker crafts serialized objects that, when
instantiated, trigger magic methods (`__wakeup`, `__destruct`, `__toString`) in
a gadget chain, potentially leading to remote code execution, file operations,
or SQL injection.

Defenses:

- Use JSON for untrusted data: `wp_json_encode()` / `json_decode()`.
- If PHP serialization is unavoidable, pass `array('allowed_classes' => false)`
  to `unserialize()` so no objects are instantiated.
- Never unserialize `$_GET`/`$_POST`/`$_COOKIE`/`$_REQUEST` directly.

Safe pattern:

    $data = json_decode( wp_unslash( $_POST['state'] ), true );
    // or, if serialization is unavoidable:
    $data = unserialize( $raw, array( 'allowed_classes' => false ) );

Maps to CWE-502 and OWASP A08:2021 Software and Data Integrity Failures.
