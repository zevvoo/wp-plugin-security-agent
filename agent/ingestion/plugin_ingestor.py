"""Ingest a plugin from a ZIP archive or a local folder into a workspace.

Responsibilities (design section 5.1):
  * Accept a ZIP file or a local directory.
  * Extract / copy the source into an isolated per-scan workspace.
  * Detect the plugin root (the directory holding the main plugin file).
  * Return the workspace path, input type, and plugin root.

GitHub URL support is intentionally deferred to a later increment; the design
lists it but the MVP focuses on ZIP + folder.
"""

from __future__ import annotations

import shutil
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from agent.ingestion.metadata_parser import find_main_plugin_file


@dataclass
class IngestResult:
    """Outcome of ingesting a plugin (design section 5.1)."""

    scan_id: str
    input_type: str  # "zip" | "folder"
    workspace_path: Path  # root of the isolated scan workspace
    plugin_root: Path  # directory containing the main plugin file
    main_file: Path | None  # main plugin file, if detected


class IngestionError(Exception):
    """Raised when a plugin cannot be ingested."""


# Guard against zip-slip: reject archive members that escape the extract dir.
def _safe_extract(archive: zipfile.ZipFile, dest: Path) -> None:
    dest = dest.resolve()
    for member in archive.namelist():
        target = (dest / member).resolve()
        if not str(target).startswith(str(dest)):
            raise IngestionError(f"Unsafe path in archive (zip-slip): {member}")
    archive.extractall(dest)


class PluginIngestor:
    def __init__(self, workspace_root: Path, keep_workspace: bool = True) -> None:
        self.workspace_root = workspace_root
        self.keep_workspace = keep_workspace

    @staticmethod
    def _new_scan_id() -> str:
        return "scan_" + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    def ingest(self, source: Path, scan_id: str | None = None) -> IngestResult:
        source = Path(source)
        if not source.exists():
            raise IngestionError(f"Input path does not exist: {source}")

        scan_id = scan_id or self._new_scan_id()
        workspace = self.workspace_root / scan_id
        extract_dir = workspace / "plugin"
        # Isolate every scan: if this workspace was used before, clear it so a
        # reused scan_id can never merge two plugins into one directory.
        if extract_dir.exists():
            shutil.rmtree(extract_dir)
        extract_dir.mkdir(parents=True, exist_ok=True)

        if source.is_file() and source.suffix.lower() == ".zip":
            input_type = "zip"
            self._extract_zip(source, extract_dir)
        elif source.is_dir():
            input_type = "folder"
            self._copy_folder(source, extract_dir)
        else:
            raise IngestionError(
                f"Unsupported input (expected .zip or a directory): {source}"
            )

        plugin_root = self._detect_plugin_root(extract_dir)
        main_file = find_main_plugin_file(plugin_root)

        return IngestResult(
            scan_id=scan_id,
            input_type=input_type,
            workspace_path=workspace,
            plugin_root=plugin_root,
            main_file=main_file,
        )

    # ---- helpers ----------------------------------------------------------

    def _extract_zip(self, archive_path: Path, dest: Path) -> None:
        try:
            with zipfile.ZipFile(archive_path) as zf:
                _safe_extract(zf, dest)
        except zipfile.BadZipFile as exc:
            raise IngestionError(f"Invalid ZIP archive: {archive_path}") from exc

    def _copy_folder(self, source: Path, dest: Path) -> None:
        # Copy into dest/<foldername> so plugin-root detection can unwrap it.
        target = dest / source.name
        shutil.copytree(source, target, dirs_exist_ok=True)

    def _detect_plugin_root(self, extract_dir: Path) -> Path:
        """Find the directory that actually contains the plugin.

        Archives commonly wrap everything in a single top-level directory
        (e.g. ``my-plugin/``). We unwrap such single-child directories, then
        prefer whichever directory contains a file with a plugin header.
        """
        current = extract_dir
        # Unwrap chains of single subdirectories with no files of their own.
        while True:
            entries = [p for p in current.iterdir() if p.name not in (".", "..")]
            subdirs = [p for p in entries if p.is_dir()]
            files = [p for p in entries if p.is_file()]
            if len(subdirs) == 1 and not files:
                current = subdirs[0]
            else:
                break

        # If the unwrapped directory has a plugin header, use it directly.
        if find_main_plugin_file(current):
            return current

        # Otherwise search one level down for a directory with a plugin header.
        for sub in sorted(p for p in current.iterdir() if p.is_dir()):
            if find_main_plugin_file(sub):
                return sub

        return current
