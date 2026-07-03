"""Plugin ingestion: archive extraction, metadata parsing, file classification."""

from agent.ingestion.file_classifier import ClassifiedFiles, FileClassifier
from agent.ingestion.metadata_parser import PluginMetadata, parse_plugin_metadata
from agent.ingestion.plugin_ingestor import IngestResult, PluginIngestor

__all__ = [
    "ClassifiedFiles",
    "FileClassifier",
    "PluginMetadata",
    "parse_plugin_metadata",
    "IngestResult",
    "PluginIngestor",
]
