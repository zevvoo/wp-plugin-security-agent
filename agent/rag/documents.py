"""Knowledge document loading + chunking for the RAG store.

Documents are Markdown files under ``agent/rag/knowledge/`` with a small YAML
frontmatter block (``title``, ``trust``, ``category``, ``cwe``). Trust levels
follow design section 7.2 (trusted / verified / internal / untrusted); the
retriever can prefer trusted content.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

KNOWLEDGE_DIR = Path(__file__).parent / "knowledge"

_FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n(.*)$", re.DOTALL)


@dataclass
class KnowledgeDoc:
    title: str
    text: str
    trust: str = "trusted"
    category: str = ""
    cwe: str = ""
    source: str = ""


@dataclass
class KnowledgeChunk:
    text: str
    title: str
    trust: str
    category: str
    cwe: str
    source: str

    def cite(self) -> str:
        tag = f"[{self.trust}] {self.title}"
        return f"{tag} ({self.cwe})" if self.cwe else tag


def load_documents(directory: Path | None = None) -> list[KnowledgeDoc]:
    directory = directory or KNOWLEDGE_DIR
    docs: list[KnowledgeDoc] = []
    if not directory.exists():
        return docs
    for path in sorted(directory.glob("*.md")):
        raw = path.read_text(encoding="utf-8", errors="replace")
        meta: dict[str, Any] = {}
        body = raw
        m = _FRONTMATTER_RE.match(raw)
        if m:
            meta = yaml.safe_load(m.group(1)) or {}
            body = m.group(2)
        docs.append(
            KnowledgeDoc(
                title=str(meta.get("title", path.stem)),
                text=body.strip(),
                trust=str(meta.get("trust", "trusted")),
                category=str(meta.get("category", "")),
                cwe=str(meta.get("cwe", "")),
                source=path.name,
            )
        )
    return docs


def chunk_documents(docs: list[KnowledgeDoc], max_words: int = 120) -> list[KnowledgeChunk]:
    """Split docs into ~``max_words``-word chunks, splitting on blank lines."""
    chunks: list[KnowledgeChunk] = []
    for doc in docs:
        for block in _split_blocks(doc.text, max_words):
            chunks.append(
                KnowledgeChunk(
                    text=block,
                    title=doc.title,
                    trust=doc.trust,
                    category=doc.category,
                    cwe=doc.cwe,
                    source=doc.source,
                )
            )
    return chunks


def _split_blocks(text: str, max_words: int) -> list[str]:
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    chunks: list[str] = []
    current: list[str] = []
    count = 0
    for para in paragraphs:
        words = len(para.split())
        if current and count + words > max_words:
            chunks.append("\n\n".join(current))
            current, count = [], 0
        current.append(para)
        count += words
    if current:
        chunks.append("\n\n".join(current))
    return chunks
