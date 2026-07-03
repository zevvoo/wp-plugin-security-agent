"""Classify plugin files by role and flag secrets.

The classifier walks the plugin workspace, skips ignored directories, buckets
files by type (PHP / JS / CSS / readme / config / other), and separately
isolates *secret* files (``wp-config.php``, ``.env``, private keys) that must
never be forwarded to an LLM (design section 6.1).
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path


_EXT_BUCKETS = {
    ".php": "php",
    ".phtml": "php",
    ".inc": "php",
    ".js": "js",
    ".jsx": "js",
    ".ts": "js",
    ".css": "css",
    ".scss": "css",
    ".json": "config",
    ".yml": "config",
    ".yaml": "config",
    ".xml": "config",
    ".ini": "config",
}

_README_NAMES = {"readme.txt", "readme.md", "readme"}


@dataclass
class ClassifiedFiles:
    """Result of classifying a plugin workspace.

    Paths are stored relative to the plugin root for portability.
    """

    root: Path
    php: list[str] = field(default_factory=list)
    js: list[str] = field(default_factory=list)
    css: list[str] = field(default_factory=list)
    config: list[str] = field(default_factory=list)
    readme: list[str] = field(default_factory=list)
    other: list[str] = field(default_factory=list)
    # Secret files are tracked but excluded from analysis payloads.
    secrets: list[str] = field(default_factory=list)

    @property
    def all_analyzable(self) -> list[str]:
        """Every file eligible for static analysis (secrets excluded)."""
        return self.php + self.js + self.css + self.config + self.readme + self.other

    def counts(self) -> dict[str, int]:
        return {
            "php": len(self.php),
            "js": len(self.js),
            "css": len(self.css),
            "config": len(self.config),
            "readme": len(self.readme),
            "other": len(self.other),
            "secrets": len(self.secrets),
        }


class FileClassifier:
    def __init__(
        self,
        ignore_dirs: list[str] | None = None,
        secret_patterns: list[str] | None = None,
    ) -> None:
        self.ignore_dirs = set(ignore_dirs or [])
        self.secret_patterns = secret_patterns or []

    def _is_secret(self, name: str) -> bool:
        lower = name.lower()
        return any(fnmatch.fnmatch(lower, pat.lower()) for pat in self.secret_patterns)

    def _is_ignored(self, rel_parts: tuple[str, ...]) -> bool:
        return any(part in self.ignore_dirs for part in rel_parts)

    def classify(self, root: Path) -> ClassifiedFiles:
        result = ClassifiedFiles(root=root)
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(root)
            if self._is_ignored(rel.parts[:-1]):
                continue

            rel_str = str(rel)
            name = path.name

            if self._is_secret(name):
                result.secrets.append(rel_str)
                continue

            if name.lower() in _README_NAMES:
                result.readme.append(rel_str)
                continue

            bucket = _EXT_BUCKETS.get(path.suffix.lower())
            if bucket == "php":
                result.php.append(rel_str)
            elif bucket == "js":
                result.js.append(rel_str)
            elif bucket == "css":
                result.css.append(rel_str)
            elif bucket == "config":
                result.config.append(rel_str)
            else:
                result.other.append(rel_str)
        return result
