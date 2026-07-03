<?php
/*
Plugin Name: Injection Classes Demo Plugin
Description: Intentionally vulnerable fixture covering the classes added in the
             2026-07-03 broad-validation round: PHP code injection, variable-flow
             object injection, concatenated file inclusion, and untrusted XML parse.
Version: 0.1.0
Author: Test Fixtures
Requires PHP: 7.4
Requires at least: 6.0
*/
if (!defined('ABSPATH')) { exit; }

// Code injection — request data reaches eval().
function icd_eval() {
    $code = $_POST['code'];
    eval($code);
}

// Object injection via a variable (not a direct unserialize($_POST[...])).
function icd_unserialize() {
    $blob = $_POST['state'];
    return unserialize($blob);
}

// LFI via concatenation (no parens, not a direct include($_GET[...])).
function icd_include() {
    include $_GET['tpl'] . '.php';
}

// Untrusted XML parse (XXE if entity expansion is enabled).
function icd_xml() {
    $xml = $_POST['xml'];
    return simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NOENT);
}
