<?php
/*
Plugin Name: Option Safe Demo Plugin
Description: Safe counterpart to option-update-demo. Saves a request VALUE into a
             FIXED option name (the common, legitimate settings-save pattern) and
             a fixed user-meta key. The taint rule focuses on the option NAME /
             meta KEY, so these must yield 0 Arbitrary-Option-Update findings —
             guards the precision of the taint conversion.
Version: 1.0.0
Author: Test Fixtures
Requires PHP: 8.0
Requires at least: 6.4
*/

if (!defined('ABSPATH')) {
    exit;
}

// Fixed option name, request value — legitimate settings save. NOT arbitrary.
add_action('wp_ajax_osafe_save', 'osafe_save');
function osafe_save() {
    check_ajax_referer('osafe_action', 'nonce');
    if (!current_user_can('manage_options')) {
        wp_send_json_error('forbidden', 403);
    }
    $value = sanitize_text_field(wp_unslash($_POST['value']));
    update_option('osafe_setting', $value);
    wp_send_json_success();
}

// Fixed meta key, request value — legitimate profile field. NOT arbitrary.
function osafe_save_meta($user_id) {
    $value = sanitize_text_field(wp_unslash($_POST['bio']));
    update_user_meta($user_id, 'osafe_bio', $value);
}
