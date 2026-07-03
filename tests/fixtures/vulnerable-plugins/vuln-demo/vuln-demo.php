<?php
/*
Plugin Name: Vulnerable Demo Plugin
Plugin URI: https://example.com/vuln-demo
Description: Intentionally vulnerable plugin used as a test fixture.
Version: 0.9.1
Author: Test Fixtures
Requires PHP: 7.4
Requires at least: 6.0
Text Domain: vuln-demo
*/

if (!defined('ABSPATH')) {
    exit;
}

// --- Reflected XSS: superglobal echoed without escaping ------------------
function vd_render_name() {
    echo $_GET['name'];
}

// --- SQL Injection: $wpdb query without prepare -------------------------
function vd_lookup_user() {
    global $wpdb;
    $id = $_GET['id'];
    return $wpdb->get_results("SELECT * FROM {$wpdb->users} WHERE ID = $id");
}

// --- Unauthenticated AJAX handler with no nonce check -------------------
add_action('wp_ajax_nopriv_vd_save', 'vd_save_settings');
add_action('wp_ajax_vd_save', 'vd_save_settings');
function vd_save_settings() {
    $value = $_POST['value'];
    update_option('vd_setting', $value);
    wp_send_json_success();
}

// --- Unsafe unserialize of user input ----------------------------------
function vd_load_state() {
    return unserialize($_POST['state']);
}

// --- SSRF via user-controlled URL --------------------------------------
function vd_fetch() {
    return wp_remote_get($_GET['url']);
}

// --- Insecure REST permission_callback ---------------------------------
add_action('rest_api_init', function () {
    register_rest_route('vuln-demo/v1', '/export', array(
        'methods'             => 'GET',
        'callback'            => 'vd_export',
        'permission_callback' => '__return_true',
    ));
});
function vd_export() {
    return get_option('vd_setting');
}
