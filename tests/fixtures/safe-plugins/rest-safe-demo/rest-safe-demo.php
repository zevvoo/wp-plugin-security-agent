<?php
/*
Plugin Name: REST Safe Demo Plugin
Description: Safe counterpart to rest-sources-demo. Same REST-param sources, but
             each flow is neutralized (prepare / wp_http_validate_url / esc_html).
             Must yield 0 findings — proves the REST sources don't cause FPs when
             the plugin sanitizes correctly.
Version: 1.0.0
Author: Test Fixtures
Requires PHP: 8.0
Requires at least: 6.4
*/

if (!defined('ABSPATH')) {
    exit;
}

add_action('rest_api_init', function () {
    register_rest_route('rest-safe-demo/v1', '/run', array(
        'methods'             => 'GET',
        'callback'            => 'rsafe_run',
        'permission_callback' => function () {
            return current_user_can('manage_options');
        },
    ));
});

function rsafe_run(WP_REST_Request $request) {
    global $wpdb;

    // Prepared SQL statement.
    $id = absint($request->get_param('id'));
    $wpdb->get_results($wpdb->prepare("SELECT * FROM {$wpdb->users} WHERE ID = %d", $id));

    // SSRF-validated URL: wp_http_validate_url() gates internal hosts.
    $candidate = $request->get_param('url');
    $url = wp_http_validate_url($candidate);
    $body = $url ? wp_remote_get($url) : null;

    // Escaped output.
    echo esc_html($request->get_param('q'));

    return $body;
}
