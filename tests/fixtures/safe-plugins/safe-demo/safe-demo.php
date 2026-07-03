<?php
/*
Plugin Name: Safe Demo Plugin
Description: A minimal plugin that follows WordPress security best practices.
Version: 1.0.0
Author: Test Fixtures
Requires PHP: 8.0
Requires at least: 6.4
*/

if (!defined('ABSPATH')) {
    exit;
}

// AJAX handler WITH nonce and capability checks, sanitized input.
add_action('wp_ajax_safe_save', 'safe_save_settings');
function safe_save_settings() {
    check_ajax_referer('safe_save_action', 'nonce');
    if (!current_user_can('manage_options')) {
        wp_send_json_error('forbidden', 403);
    }
    $value = sanitize_text_field(wp_unslash($_POST['value']));
    update_option('safe_setting', $value);
    wp_send_json_success();
}

// Escaped output.
function safe_render_name() {
    $name = isset($_GET['name']) ? sanitize_text_field(wp_unslash($_GET['name'])) : '';
    echo esc_html($name);
}

// Prepared SQL statement.
function safe_lookup_user($id) {
    global $wpdb;
    return $wpdb->get_results(
        $wpdb->prepare("SELECT * FROM {$wpdb->users} WHERE ID = %d", absint($id))
    );
}

// REST route with a real capability check.
add_action('rest_api_init', function () {
    register_rest_route('safe-demo/v1', '/export', array(
        'methods'             => 'GET',
        'callback'            => 'safe_export',
        'permission_callback' => function () {
            return current_user_can('manage_options');
        },
    ));
});
function safe_export() {
    return get_option('safe_setting');
}
