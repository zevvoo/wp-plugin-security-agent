<?php
/*
Plugin Name: Command Safe Demo Plugin
Description: Safe counterpart to command-injection-demo. Same request sources, but
             each argument is wrapped in escapeshellarg() before reaching the shell,
             so the command-injection rule must yield 0 findings.
Version: 1.0.0
Author: Test Fixtures
Requires PHP: 8.0
Requires at least: 6.4
*/

if (!defined('ABSPATH')) {
    exit;
}

add_action('wp_ajax_csafe_ping', 'csafe_ping');
function csafe_ping() {
    check_ajax_referer('csafe_action', 'nonce');
    if (!current_user_can('manage_options')) {
        wp_send_json_error('forbidden', 403);
    }
    $host = escapeshellarg($_POST['host']);
    exec("ping -c 1 " . $host, $out);
    wp_send_json($out);
}
