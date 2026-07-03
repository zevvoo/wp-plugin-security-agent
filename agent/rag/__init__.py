"""RAG knowledge base: embeddings, vector store, and retriever."""

from agent.rag.documents import (
    KnowledgeChunk,
    KnowledgeDoc,
    chunk_documents,
    load_documents,
)
from agent.rag.embeddings import EmbeddingProvider, HashEmbeddings, OpenAIEmbeddings
from agent.rag.retriever import RAGRetriever, build_retriever
from agent.rag.store import ScoredChunk, VectorStore

__all__ = [
    "KnowledgeChunk",
    "KnowledgeDoc",
    "chunk_documents",
    "load_documents",
    "EmbeddingProvider",
    "HashEmbeddings",
    "OpenAIEmbeddings",
    "RAGRetriever",
    "build_retriever",
    "ScoredChunk",
    "VectorStore",
]
