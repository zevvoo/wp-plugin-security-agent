<?php
/*
Plugin Name: Entrypoints Demo
Description: Fixture exercising the WordPress entrypoint extractor and linker.
Version: 1.0.0
Author: Test Fixtures
*/

if (!defined('ABSPATH')) {
    exit;
}

// Unauthenticated AJAX with NO guards -> public + unguarded writer.
add_action('wp_ajax_nopriv_ep_export', 'ep_export');
add_action('wp_ajax_ep_export', 'ep_export');
function ep_export() {
    $id = $_POST['id'];
    update_option('ep_last', $id);
    wp_send_json_success();
}

// Authenticated AJAX WITH nonce + capability -> guarded.
add_action('wp_ajax_ep_save', 'ep_save');
function ep_save() {
    check_ajax_referer('ep_save', 'nonce');
    if (!current_user_can('manage_options')) {
        wp_send_json_error();
    }
    $v = sanitize_text_field(wp_unslash($_POST['v']));
    update_option('ep_v', $v);
}

// REST routes: one open, one with a real capability check.
add_action('rest_api_init', function () {
    register_rest_route('ep/v1', '/open', array(
        'methods'             => 'GET',
        'callback'            => 'ep_rest_open',
        'permission_callback' => '__return_true',
    ));
    register_rest_route('ep/v1', '/secure', array(
        'methods'             => 'POST',
        'callback'            => 'ep_rest_secure',
        'permission_callback' => function () {
            return current_user_can('edit_posts');
        },
    ));
});
function ep_rest_open() {
    return get_option('ep_v');
}
function ep_rest_secure() {
    return update_option('ep_v', 'x');
}

// Shortcode.
add_shortcode('ep_box', 'ep_box_render');
function ep_box_render($atts) {
    return 'box';
}

// Admin pages with differing capabilities.
add_action('admin_menu', function () {
    add_menu_page('EP', 'EP', 'read', 'ep-admin', 'ep_admin_page');
    add_submenu_page('ep-admin', 'Sub', 'Sub', 'manage_options', 'ep-sub', 'ep_sub_page');
});
function ep_admin_page() {
    echo 'admin';
}
function ep_sub_page() {
    echo 'sub';
}
