"""Deterministic offline and hosted implementations of the embedding interface."""

import hashlib
import math
import re
from collections.abc import Sequence
from typing import Protocol

import httpx
from pydantic import BaseModel, FiniteFloat, SecretStr

from app.config import Settings
from app.tools.network import request_json

DIMENSIONS = 1536
OPENAI_EMBEDDINGS = "https://api.openai.com/v1/embeddings"
_TOKEN = re.compile(r"[a-z0-9]+")


class Embedder(Protocol):
    """Embed text into vectors from a named, compatible space."""

    model_id: str

    async def embed(self, texts: Sequence[str]) -> list[list[float]]:
        """Return one vector for each input, in input order."""
        ...


def validate_vector(vector: list[float], dimension: int = DIMENSIONS) -> list[float]:
    """Reject invalid or zero vectors before similarity comparisons."""
    if len(vector) != dimension or not all(math.isfinite(item) for item in vector):
        raise ValueError("Invalid embedding shape")
    if not any(vector):
        raise ValueError("Zero embeddings cannot be compared")
    return vector


class FakeEmbedder:
    """Stable hashing of lexical features for offline tests and demos."""

    model_id = "fake-hash-v1"

    def __init__(self, dimension: int = DIMENSIONS) -> None:
        self.dimension = dimension

    def vector(self, text: str) -> list[float]:
        """Return a normalized bag-of-words vector with adjacent term features."""
        tokens = _TOKEN.findall(text.lower()) or [""]
        features = [(token, 1.0) for token in tokens]
        features.extend(
            (f"{left} {right}", 0.5) for left, right in zip(tokens, tokens[1:], strict=False)
        )
        values = [0.0] * self.dimension
        for feature, weight in features:
            bucket = int.from_bytes(hashlib.blake2b(feature.encode(), digest_size=8).digest())
            values[bucket % self.dimension] += weight
        norm = math.sqrt(sum(value**2 for value in values))
        return [value / norm for value in values]

    async def embed(self, texts: Sequence[str]) -> list[list[float]]:
        """Embed text deterministically without network access."""
        return [self.vector(text) for text in texts]


class _EmbeddingItem(BaseModel):
    index: int
    embedding: list[FiniteFloat]


class _EmbeddingResponse(BaseModel):
    data: list[_EmbeddingItem]


class OpenAIEmbedder:
    """Read embeddings from the configured OpenAI embedding model."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        key: SecretStr,
        model: str,
        timeout: float,
        dimension: int = DIMENSIONS,
    ) -> None:
        self._client = client
        self._key = key
        self._model = model
        self._timeout = timeout
        self.dimension = dimension
        self.model_id = f"openai:{model}"

    async def embed(self, texts: Sequence[str]) -> list[list[float]]:
        """Batch requests and validate that every vector corresponds to an input."""
        vectors: list[list[float]] = []
        for offset in range(0, len(texts), 64):
            batch = list(texts[offset : offset + 64])
            payload = await request_json(
                self._client,
                "POST",
                OPENAI_EMBEDDINGS,
                timeout=self._timeout,
                headers={"Authorization": f"Bearer {self._key.get_secret_value()}"},
                json_body={"input": batch, "model": self._model, "dimensions": self.dimension},
            )
            items = sorted(
                _EmbeddingResponse.model_validate(payload).data, key=lambda item: item.index
            )
            if [item.index for item in items] != list(range(len(batch))):
                raise ValueError("Unexpected embedding response indices")
            vectors.extend(validate_vector(item.embedding, self.dimension) for item in items)
        return vectors


def configured_embedder(
    settings: Settings, client: httpx.AsyncClient, *, dimension: int = DIMENSIONS
) -> Embedder:
    """Select hosted embeddings when configured with a usable key."""
    key = settings.openai_api_key
    if settings.embedding_provider != "fake" and key and key.get_secret_value().strip():
        return OpenAIEmbedder(
            client, key, settings.embedding_model, settings.tool_timeout_s, dimension
        )
    return FakeEmbedder(dimension)
