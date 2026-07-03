<?php
/*
Plugin Name: Open Redirect Safe Demo Plugin
Description: Safe counterpart — request URL is validated with wp_validate_redirect()
             / uses wp_safe_redirect(), so no open-redirect finding should fire.
Version: 1.0.0
Author: Test Fixtures
Requires PHP: 8.0
Requires at least: 6.4
*/
if (!defined('ABSPATH')) { exit; }

// Validated redirect target.
function orsafe_go() {
    $url = wp_validate_redirect($_GET['redirect_to'], home_url());
    wp_redirect($url);
    exit;
}

// wp_safe_redirect() restricts to allowed hosts internally.
function orsafe_go_safe() {
    wp_safe_redirect($_REQUEST['next']);
    exit;
}
