<?php
/*
Plugin Name: Open Redirect Demo Plugin
Description: Intentionally vulnerable fixture — a request-controlled URL reaches
             wp_redirect()/Location header without validation (CWE-601).
Version: 0.1.0
Author: Test Fixtures
Requires PHP: 7.4
Requires at least: 6.0
*/
if (!defined('ABSPATH')) { exit; }

// Open redirect: request param -> wp_redirect (via a variable).
function ordemo_go() {
    $url = $_GET['redirect_to'];
    wp_redirect($url);
    exit;
}

// Open redirect via a raw Location header.
function ordemo_go_header() {
    header('Location: ' . $_REQUEST['next']);
}
