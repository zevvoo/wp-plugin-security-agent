"""In-memory vector store (dependency-free cosine search).

Sufficient for the MVP's small knowledge corpus. Can be swapped for Chroma /
FAISS / pgvector later without changing the retriever interface.
"""

from __future__ import annotations

from dataclasses import dataclass

from agent.rag.documents import KnowledgeChunk
from agent.rag.embeddings import cosine


@dataclass
class ScoredChunk:
    chunk: KnowledgeChunk
    score: float


class VectorStore:
    def __init__(self) -> None:
        self._items: list[tuple[KnowledgeChunk, list[float]]] = []

    def add(self, chunk: KnowledgeChunk, vector: list[float]) -> None:
        self._items.append((chunk, vector))

    def __len__(self) -> int:
        return len(self._items)

    def search(self, query_vec: list[float], k: int = 3) -> list[ScoredChunk]:
        scored = [
            ScoredChunk(chunk=chunk, score=cosine(query_vec, vec))
            for chunk, vec in self._items
        ]
        scored.sort(key=lambda s: s.score, reverse=True)
        return scored[:k]
