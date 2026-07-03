"""RAG retriever: embed the knowledge corpus once, retrieve per query.

The retriever gives the LLM reviewer trusted WordPress security context relevant
to a finding, improving the consistency of vulnerability classification and
remediation guidance (design section 7.1).
"""

from __future__ import annotations

from typing import Any

from agent.rag.documents import (
    KnowledgeChunk,
    chunk_documents,
    load_documents,
)
from agent.rag.embeddings import (
    EmbeddingProvider,
    HashEmbeddings,
    OpenAIEmbeddings,
)
from agent.rag.store import ScoredChunk, VectorStore

# Trust levels the reviewer should prefer (design section 7.2).
_TRUST_WEIGHT = {"trusted": 1.0, "verified": 0.95, "internal": 0.8, "untrusted": 0.4}


class RAGRetriever:
    def __init__(self, embeddings: EmbeddingProvider, chunks: list[KnowledgeChunk]) -> None:
        self.embeddings = embeddings
        self.store = VectorStore()
        if chunks:
            vectors = embeddings.embed_many([c.text for c in chunks])
            for chunk, vec in zip(chunks, vectors):
                self.store.add(chunk, vec)

    def retrieve(self, query: str, k: int = 3) -> list[ScoredChunk]:
        if len(self.store) == 0 or not query.strip():
            return []
        qvec = self.embeddings.embed(query)
        # Over-fetch, then re-rank by score × trust weight, and return top-k.
        candidates = self.store.search(qvec, k=max(k * 3, k))
        for sc in candidates:
            sc.score *= _TRUST_WEIGHT.get(sc.chunk.trust, 0.6)
        candidates.sort(key=lambda s: s.score, reverse=True)
        return candidates[:k]


def build_retriever(config: Any) -> RAGRetriever:
    """Construct a retriever from config (``rag.embeddings``)."""
    backend = str(config.get("rag.embeddings", "hash")).lower()
    if backend == "openai":
        embeddings: EmbeddingProvider = OpenAIEmbeddings(
            model=config.get("rag.openai_embed_model", "text-embedding-3-small")
        )
        if not embeddings.is_available():  # graceful fallback to offline
            embeddings = HashEmbeddings()
    else:
        embeddings = HashEmbeddings()

    chunks = chunk_documents(load_documents())
    return RAGRetriever(embeddings, chunks)
