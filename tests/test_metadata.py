"""Tests for plugin header parsing and main-file detection."""

from __future__ import annotations

from agent.ingestion.metadata_parser import (
    find_main_plugin_file,
    parse_header_string,
    parse_plugin_metadata,
)


def test_parse_header_string_extracts_fields():
    header = """
    /*
    Plugin Name: Example Plugin
    Version: 1.2.3
    Author: Example Author
    Requires PHP: 8.0
    Requires at least: 6.0
    */
    """
    fields = parse_header_string(header)
    assert fields["plugin_name"] == "Example Plugin"
    assert fields["version"] == "1.2.3"
    assert fields["author"] == "Example Author"
    assert fields["requires_php"] == "8.0"
    assert fields["requires_wordpress"] == "6.0"


def test_parse_plugin_metadata_reads_fixture(vuln_plugin_dir):
    main = vuln_plugin_dir / "vuln-demo.php"
    meta = parse_plugin_metadata(main, vuln_plugin_dir)
    assert meta.is_plugin
    assert meta.plugin_name == "Vulnerable Demo Plugin"
    assert meta.version == "0.9.1"
    assert meta.main_file == "vuln-demo.php"


def test_find_main_plugin_file(vuln_plugin_dir):
    main = find_main_plugin_file(vuln_plugin_dir)
    assert main is not None
    assert main.name == "vuln-demo.php"


def test_non_plugin_php_is_not_detected(tmp_path):
    (tmp_path / "helper.php").write_text("<?php echo 'no header';")
    assert find_main_plugin_file(tmp_path) is None
