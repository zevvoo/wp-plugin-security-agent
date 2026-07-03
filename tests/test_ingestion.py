"""Tests for plugin ingestion (folder + zip) and file classification."""

from __future__ import annotations

import zipfile
from pathlib import Path

from agent.ingestion.file_classifier import FileClassifier
from agent.ingestion.plugin_ingestor import PluginIngestor


def test_ingest_folder(tmp_path, vuln_plugin_dir):
    ingestor = PluginIngestor(workspace_root=tmp_path)
    result = ingestor.ingest(vuln_plugin_dir, scan_id="scan_test")

    assert result.input_type == "folder"
    assert result.main_file is not None
    assert result.main_file.name == "vuln-demo.php"
    assert (result.plugin_root / "vuln-demo.php").exists()


def test_ingest_zip(tmp_path, vuln_plugin_dir):
    # Build a zip that wraps the plugin in a top-level directory.
    zip_path = tmp_path / "vuln-demo.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for php in vuln_plugin_dir.rglob("*.php"):
            zf.write(php, arcname=f"vuln-demo/{php.name}")

    ingestor = PluginIngestor(workspace_root=tmp_path / "ws")
    result = ingestor.ingest(zip_path, scan_id="scan_zip")

    assert result.input_type == "zip"
    assert result.main_file is not None
    assert result.main_file.name == "vuln-demo.php"


def test_zip_slip_is_rejected(tmp_path):
    zip_path = tmp_path / "evil.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("../../evil.php", "<?php echo 'pwned';")

    ingestor = PluginIngestor(workspace_root=tmp_path / "ws")
    try:
        ingestor.ingest(zip_path, scan_id="scan_evil")
    except Exception as exc:  # IngestionError
        assert "zip-slip" in str(exc).lower()
    else:
        raise AssertionError("zip-slip archive was not rejected")


def test_classifier_buckets_and_secrets(tmp_path):
    root = tmp_path / "plugin"
    (root / "includes").mkdir(parents=True)
    (root / "main.php").write_text("<?php")
    (root / "includes" / "ajax.php").write_text("<?php")
    (root / "assets").mkdir()
    (root / "assets" / "app.js").write_text("//")
    (root / "readme.txt").write_text("=== Plugin ===")
    (root / "wp-config.php").write_text("<?php // secret")
    (root / "node_modules").mkdir()
    (root / "node_modules" / "dep.js").write_text("//")

    classifier = FileClassifier(
        ignore_dirs=["node_modules"],
        secret_patterns=["wp-config.php", ".env"],
    )
    result = classifier.classify(root)

    assert "main.php" in result.php
    assert "includes/ajax.php" in result.php
    assert "assets/app.js" in result.js
    assert "readme.txt" in result.readme
    assert "wp-config.php" in result.secrets
    # ignored dir is excluded entirely
    assert all("node_modules" not in p for p in result.all_analyzable)
