<?php
/*
Plugin Name: Command Injection Demo Plugin
Plugin URI: https://example.com/command-injection-demo
Description: Intentionally vulnerable fixture for OS command injection — a request
             value flows (via a variable) into exec()/shell_exec(). Proves the
             command-injection taint rule (PROJECT_STATUS §6.6). Real CVEs like
             wp-db-backup's `exec("gzip $file")` are interprocedural (object
             property across methods) and stay out of scope; this covers the
             direct/variable-flow case the agent previously could not detect at all.
Version: 0.1.0
Author: Test Fixtures
Requires PHP: 7.4
Requires at least: 6.0
Text Domain: command-injection-demo
*/

if (!defined('ABSPATH')) {
    exit;
}

// --- OS command injection: request value -> exec via an intermediate variable ---
add_action('wp_ajax_cid_ping', 'cid_ping');
function cid_ping() {
    $host = $_POST['host'];
    exec("ping -c 1 " . $host, $out);
    wp_send_json($out);
}

// --- Also via shell_exec on $_GET ---
function cid_convert() {
    $name = $_GET['name'];
    return shell_exec("convert /tmp/in.png /tmp/{$name}.png");
}
