<?php
/*
Plugin Name: Option Update Demo Plugin
Plugin URI: https://example.com/option-update-demo
Description: Intentionally vulnerable fixture for Arbitrary Option Update. Mirrors
             the variable-flow shape of wp-gdpr-compliance CVE-2018-19207 and
             wpc-smart-upsell-funnel CVE-2025-30772: a request-controlled OPTION
             NAME reaches update_option() through an intermediate (and even
             "sanitized") variable. Proves the taint conversion of options.yml.
Version: 0.1.0
Author: Test Fixtures
Requires PHP: 7.4
Requires at least: 6.0
Text Domain: option-update-demo
*/

if (!defined('ABSPATH')) {
    exit;
}

// --- Arbitrary Option Update: tainted option NAME via a variable -------------
// sanitize_key() does NOT save this — `default_role` survives it.
add_action('wp_ajax_oud_save', 'oud_save');
function oud_save() {
    $name  = sanitize_key($_POST['name']);
    $value = $_POST['value'];
    update_option($name, $value);
    wp_send_json_success();
}

// --- Arbitrary user-meta KEY (privilege escalation shape) --------------------
function oud_save_meta($user_id) {
    $key = $_REQUEST['meta_key'];
    update_user_meta($user_id, $key, $_REQUEST['meta_value']);
}
