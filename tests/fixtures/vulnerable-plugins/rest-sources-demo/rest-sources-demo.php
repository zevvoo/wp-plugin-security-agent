<?php
/*
Plugin Name: REST Sources Demo Plugin
Plugin URI: https://example.com/rest-sources-demo
Description: Intentionally vulnerable fixture whose taint SOURCE is a WP_REST_Request
             param (not a superglobal). Mirrors the ditty-class REST SSRF miss
             (CVE-2025-8085) that PROJECT_STATUS §6 recorded, plus REST-sourced
             SQLi and XSS. Used to prove REST params are now tracked as sources.
Version: 0.1.0
Author: Test Fixtures
Requires PHP: 7.4
Requires at least: 6.0
Text Domain: rest-sources-demo
*/

if (!defined('ABSPATH')) {
    exit;
}

add_action('rest_api_init', function () {
    register_rest_route('rest-sources-demo/v1', '/run', array(
        'methods'             => 'GET',
        'callback'            => 'rsd_run',
        'permission_callback' => '__return_true',
    ));
});

// Source = REST param. Three sinks, all unsanitized.
function rsd_run(WP_REST_Request $request) {
    global $wpdb;

    // --- REST-sourced SQL Injection: get_param() -> $wpdb without prepare ---
    $id = $request->get_param('id');
    $wpdb->get_results("SELECT * FROM {$wpdb->users} WHERE ID = $id");

    // --- REST-sourced SSRF (ditty-class): get_param() -> wp_remote_get -------
    $url = $request->get_param('url');
    $body = wp_remote_get($url);

    // --- REST-sourced reflected XSS: get_param() echoed without escaping -----
    echo $request->get_param('q');

    return $body;
}
