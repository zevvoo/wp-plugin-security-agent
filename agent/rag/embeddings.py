"""Embedding providers for the RAG knowledge base.

Two backends, mirroring the LLM layer's design:

  * ``HashEmbeddings`` — a zero-dependency, deterministic, offline embedding
    (feature hashing over tokens). Crude but real: cosine similarity approximates
    keyword overlap, which is enough for retrieval in tests and no-key dev.
  * ``OpenAIEmbeddings`` — real dense embeddings via the OpenAI API.

Both return plain ``list[float]`` vectors so the store stays dependency-free.
"""

from __future__ import annotations

import hashlib
import importlib.util
import math
import os
import re
from abc import ABC, abstractmethod

_TOKEN_RE = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]+")


def _tokens(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


class EmbeddingProvider(ABC):
    name: str = "embeddings"

    @abstractmethod
    def is_available(self) -> bool: ...

    @abstractmethod
    def embed_many(self, texts: list[str]) -> list[list[float]]: ...

    def embed(self, text: str) -> list[float]:
        return self.embed_many([text])[0]


class HashEmbeddings(EmbeddingProvider):
    """Deterministic offline embedding via feature hashing."""

    name = "hash"

    def __init__(self, dim: int = 256) -> None:
        self.dim = dim

    def is_available(self) -> bool:
        return True

    def _embed_one(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        for tok in _tokens(text):
            digest = hashlib.md5(tok.encode("utf-8")).digest()
            h = int.from_bytes(digest[:4], "big")
            idx = h % self.dim
            sign = 1.0 if (digest[4] & 1) else -1.0
            vec[idx] += sign
        norm = math.sqrt(sum(x * x for x in vec)) or 1.0
        return [x / norm for x in vec]

    def embed_many(self, texts: list[str]) -> list[list[float]]:
        return [self._embed_one(t) for t in texts]


class OpenAIEmbeddings(EmbeddingProvider):
    """Dense embeddings via the OpenAI API."""

    name = "openai"

    def __init__(self, model: str = "text-embedding-3-small") -> None:
        self.model = model
        self._client = None

    def is_available(self) -> bool:
        return (
            importlib.util.find_spec("openai") is not None
            and bool(os.environ.get("OPENAI_API_KEY"))
        )

    def _get_client(self):
        if self._client is None:
            from openai import OpenAI

            self._client = OpenAI()
        return self._client

    def embed_many(self, texts: list[str]) -> list[list[float]]:
        resp = self._get_client().embeddings.create(model=self.model, input=texts)
        return [d.embedding for d in resp.data]


def cosine(a: list[float], b: list[float]) -> float:
    if len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a)) or 1.0
    nb = math.sqrt(sum(y * y for y in b)) or 1.0
    return dot / (na * nb)
