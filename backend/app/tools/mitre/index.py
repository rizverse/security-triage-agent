"""Memory/JSON and PostgreSQL implementations of the technique index."""

import json
import math
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Protocol

from psycopg import AsyncConnection
from pydantic import SecretStr, TypeAdapter

from app.tools.mitre.embeddings import Embedder, FakeEmbedder, validate_vector
from app.tools.mitre.models import Technique, TechniqueMatch

FIXTURE_PATH = Path(__file__).resolve().parents[3] / "data" / "fixtures" / "mitre_subset.json"
_TECHNIQUES = TypeAdapter(list[Technique])


@dataclass(frozen=True)
class EmbeddedTechnique:
    """Technique metadata with a vector in a specific embedding space."""

    technique: Technique
    vector: list[float]


class MitreIndex(Protocol):
    """Search and enumerate technique IDs from the configured index."""

    async def search(self, vector: list[float], top_k: int) -> list[TechniqueMatch]:
        """Return the closest matches and their similarity scores."""
        ...

    async def allowed_technique_ids(self) -> set[str]:
        """Return the technique IDs present in the index."""
        ...


def read_techniques(path: Path) -> list[Technique]:
    """Read and validate a JSON-file technique catalog."""
    return _TECHNIQUES.validate_json(path.read_bytes())


def embedding_text(technique: Technique) -> str:
    """Use the same technique text for fixture and seeded indices."""
    return f"{technique.name} {technique.name} {technique.description}"


async def embed_techniques(
    techniques: list[Technique],
    embedder: Embedder,
) -> list[EmbeddedTechnique]:
    """Embed technique records and verify one vector per technique."""
    vectors = await embedder.embed([embedding_text(item) for item in techniques])
    return [
        EmbeddedTechnique(item, validate_vector(vector))
        for item, vector in zip(techniques, vectors, strict=True)
    ]


def _cosine(left: list[float], right: list[float]) -> float:
    left_norm = math.sqrt(math.fsum(item * item for item in left))
    right_norm = math.sqrt(math.fsum(item * item for item in right))
    return math.fsum(a * b for a, b in zip(left, right, strict=True)) / (left_norm * right_norm)


class MemoryMitreIndex:
    """An immutable, exact cosine index for the bundled or exported JSON catalog."""

    def __init__(self, records: list[EmbeddedTechnique]) -> None:
        self._records = tuple(records)

    @classmethod
    def from_json(cls, path: Path, embedder: FakeEmbedder) -> "MemoryMitreIndex":
        """Build an offline index from a local, read-only JSON catalog."""
        return cls(
            [
                EmbeddedTechnique(item, embedder.vector(embedding_text(item)))
                for item in read_techniques(path)
            ]
        )

    async def search(self, vector: list[float], top_k: int) -> list[TechniqueMatch]:
        """Order by cosine similarity with technique ID as the stable tie-breaker."""
        validate_vector(vector)
        ranked = sorted(
            ((_cosine(vector, row.vector), row.technique) for row in self._records),
            key=lambda item: (-item[0], item[1].technique_id),
        )
        return [
            TechniqueMatch.from_technique(technique, score) for score, technique in ranked[:top_k]
        ]

    async def allowed_technique_ids(self) -> set[str]:
        """Return an independent set of IDs in the stored catalog."""
        return {record.technique.technique_id for record in self._records}


@lru_cache(maxsize=1)
def fixture_index() -> MemoryMitreIndex:
    """Build the small bundled index once per process."""
    return MemoryMitreIndex.from_json(FIXTURE_PATH, FakeEmbedder())


class PostgresMitreIndex:
    """Exact pgvector retrieval partitioned by ATT&CK version and embedding model."""

    def __init__(self, url: SecretStr, attack_version: str, embedding_model: str) -> None:
        self._url = url
        self._version = attack_version
        self._model = embedding_model

    async def search(self, vector: list[float], top_k: int) -> list[TechniqueMatch]:
        """Read using bound values and pgvector's cosine distance."""
        query = json.dumps(validate_vector(vector), separators=(",", ":"))
        async with await AsyncConnection.connect(
            self._url.get_secret_value(), connect_timeout=5
        ) as conn:
            cursor = await conn.execute(
                """
                SELECT technique_id, name, tactics, description, platforms, attack_version,
                       1 - (embedding <=> %s::vector) AS score
                FROM mitre_techniques
                WHERE attack_version = %s AND embedding_model = %s
                ORDER BY score DESC, technique_id
                LIMIT %s
                """,
                (query, self._version, self._model, top_k),
            )
            rows = await cursor.fetchall()

        return [
            TechniqueMatch.from_technique(
                Technique(
                    technique_id=row[0],
                    name=row[1],
                    tactics=row[2],
                    description=row[3],
                    platforms=row[4],
                    attack_version=row[5],
                ),
                row[6],
            )
            for row in rows
        ]

    async def allowed_technique_ids(self) -> set[str]:
        """Return IDs for the same version and model used by search."""
        async with await AsyncConnection.connect(
            self._url.get_secret_value(), connect_timeout=5
        ) as conn:
            cursor = await conn.execute(
                "SELECT technique_id FROM mitre_techniques "
                "WHERE attack_version = %s AND embedding_model = %s",
                (self._version, self._model),
            )
            return {row[0] for row in await cursor.fetchall()}

    async def replace(self, records: list[EmbeddedTechnique]) -> None:
        """Replace one version/model partition atomically after validating all records."""
        if not records or any(row.technique.attack_version != self._version for row in records):
            raise ValueError("Expected a non-empty catalog with the configured ATT&CK version")
        values = [
            (
                row.technique.technique_id,
                row.technique.name,
                row.technique.tactics,
                row.technique.description,
                row.technique.platforms,
                self._version,
                self._model,
                json.dumps(validate_vector(row.vector), separators=(",", ":")),
            )
            for row in records
        ]
        async with await AsyncConnection.connect(
            self._url.get_secret_value(), connect_timeout=5
        ) as conn:
            async with conn.cursor() as cursor:
                await cursor.execute("LOCK TABLE mitre_techniques IN SHARE ROW EXCLUSIVE MODE")
                await cursor.execute(
                    "DELETE FROM mitre_techniques "
                    "WHERE attack_version = %s AND embedding_model = %s",
                    (self._version, self._model),
                )
                await cursor.executemany(
                    """
                    INSERT INTO mitre_techniques
                      (technique_id, name, tactics, description, platforms,
                       attack_version, embedding_model, embedding)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s::vector)
                    """,
                    values,
                )
