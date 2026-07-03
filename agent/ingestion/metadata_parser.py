"""Parse the WordPress plugin file header block.

A WordPress plugin is identified by a header comment in its main PHP file::

    /*
    Plugin Name: Example Plugin
    Version: 1.2.3
    Author: Example Author
    Requires PHP: 8.0
    Requires at least: 6.0
    */

This module extracts those fields. The presence of a ``Plugin Name:`` header is
the canonical signal that a given ``.php`` file is a plugin's main file, so this
parser is also used during plugin-root detection.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Header fields are only read from the top of the file; WordPress itself only
# scans the first 8 KB of the main file, so we do the same to stay fast/safe.
_HEADER_SCAN_BYTES = 8192

# Maps normalized header labels -> our metadata field names.
_HEADER_FIELDS = {
    "plugin name": "plugin_name",
    "plugin uri": "plugin_uri",
    "description": "description",
    "version": "version",
    "author": "author",
    "author uri": "author_uri",
    "requires php": "requires_php",
    "requires at least": "requires_wordpress",
    "text domain": "text_domain",
    "license": "license",
}


@dataclass
class PluginMetadata:
    """Structured plugin header metadata (design section 5.2)."""

    plugin_name: str | None = None
    version: str | None = None
    author: str | None = None
    description: str | None = None
    plugin_uri: str | None = None
    author_uri: str | None = None
    requires_php: str | None = None
    requires_wordpress: str | None = None
    text_domain: str | None = None
    license: str | None = None
    main_file: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items()}

    @property
    def is_plugin(self) -> bool:
        return bool(self.plugin_name)


def _read_header_block(php_path: Path) -> str:
    """Return the first PHP block comment near the top of the file."""
    try:
        with php_path.open("r", encoding="utf-8", errors="replace") as fh:
            head = fh.read(_HEADER_SCAN_BYTES)
    except OSError:
        return ""
    return head


def parse_header_string(text: str) -> dict[str, str]:
    """Extract ``Label: value`` pairs from plugin header text."""
    fields: dict[str, str] = {}
    for raw_line in text.splitlines():
        # Strip leading comment decoration like ``*`` or ``//``.
        line = raw_line.strip().lstrip("*").strip()
        match = re.match(r"^([A-Za-z][A-Za-z \-]+?):\s*(.+)$", line)
        if not match:
            continue
        label = match.group(1).strip().lower()
        if label in _HEADER_FIELDS:
            fields[_HEADER_FIELDS[label]] = match.group(2).strip()
    return fields


def parse_plugin_metadata(php_path: Path, root: Path | None = None) -> PluginMetadata:
    """Parse plugin metadata from a single PHP file."""
    header_text = _read_header_block(php_path)
    fields = parse_header_string(header_text)
    meta = PluginMetadata(**fields)
    if root is not None:
        try:
            meta.main_file = str(php_path.relative_to(root))
        except ValueError:
            meta.main_file = str(php_path)
    else:
        meta.main_file = php_path.name
    return meta


def find_main_plugin_file(root: Path) -> Path | None:
    """Locate the main plugin file within ``root``.

    Strategy: scan top-level ``.php`` files first (WordPress requires the header
    to be in a file at the plugin's top level), then fall back to a shallow
    recursive scan. The first file containing a ``Plugin Name:`` header wins.
    """
    top_level = sorted(root.glob("*.php"))
    for candidate in top_level:
        if parse_plugin_metadata(candidate, root).is_plugin:
            return candidate

    # Fallback: some archives nest one directory deep.
    for candidate in sorted(root.glob("*/*.php")):
        if parse_plugin_metadata(candidate, root).is_plugin:
            return candidate
    return None
