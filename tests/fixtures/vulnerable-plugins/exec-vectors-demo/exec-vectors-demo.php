<?php
/*
Plugin Name: Exec Vectors Demo Plugin
Description: Vulnerable fixture for the 2026-07-03 round-2 classes: cURL-based SSRF,
             request-controlled callable (RCE), and PHP variable overwrite.
Version: 0.1.0
Author: Test Fixtures
Requires PHP: 7.4
Requires at least: 6.0
*/
if (!defined('ABSPATH')) { exit; }

// cURL SSRF — request URL set via CURLOPT_URL.
function evd_curl() {
    $ch = curl_init();
    curl_setopt($ch, CURLOPT_URL, $_GET['url']);
    return curl_exec($ch);
}

// Request-controlled callable — arbitrary function execution.
function evd_callable() {
    call_user_func($_POST['fn'], 'arg');
}

// Variable overwrite via extract() of a superglobal.
function evd_extract() {
    extract($_POST);
}

// Variable overwrite via single-arg parse_str().
function evd_parsestr() {
    parse_str($_GET['q']);
}
