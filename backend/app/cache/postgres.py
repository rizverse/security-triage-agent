"""Versioned report and tool caches backed by Postgres and pgvector."""

import json
import re
from functools import cached_property
from typing import Any, cast

from pydantic import JsonValue
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.cache.store import CacheKey, Match, Version
from app.db.session import trace_engine
from app.domain.schemas import TriageReport


class PostgresCache:
    """Use pooled runtime credentials and atomic SQL hit updates."""

    def __init__(
        self,
        database_url: str,
        *,
        engine: AsyncEngine | None = None,
        schema: str = "public",
    ) -> None:
        if not re.fullmatch(r"[a-z_][a-z0-9_]*", schema):
            raise ValueError("Invalid cache schema name")
        self._database_url = database_url
        self._engine = engine
        self._reports = f'"{schema}".semantic_cache'
        self._tools = f'"{schema}".tool_cache'

    @cached_property
    def engine(self) -> AsyncEngine:
        """Initialize connection options only when a cache is used."""
        return self._engine if self._engine is not None else trace_engine(self._database_url)

    @staticmethod
    def _match(report: Any, score: float | None = None) -> Match:
        value = (
            TriageReport.model_validate_json(report)
            if isinstance(report, str)
            else (TriageReport.model_validate(report))
        )
        return Match(value, score)

    async def exact(self, key: CacheKey) -> Match | None:
        """Read and increment a live, guarded exact entry in one transaction."""
        async with self.engine.begin() as connection:
            row = (
                await connection.execute(
                    text(f"""
                UPDATE {self._reports}
                SET hit_count = hit_count + 1, last_hit_at = now()
                WHERE id = :id AND expires_at > now() AND ioc_set = CAST(:iocs AS text[])
                RETURNING report_json
            """),
                    {"id": key.exact, "iocs": list(key.iocs)},
                )
            ).first()
        return self._match(row[0]) if row else None

    async def nearest(
        self,
        key: CacheKey,
        vector: list[float],
        threshold: float,
        overlap: float,
    ) -> Match | None:
        """Rank compatible rows only after checking the hard IOC guard."""
        dimension = key.version.dimension
        async with self.engine.begin() as connection:
            row = (
                await connection.execute(
                    text(f"""
                WITH nearest AS (
                    SELECT id, alert_embedding::vector({dimension}) <=>
                        CAST(:embedding AS vector({dimension})) AS distance
                    FROM {self._reports}
                    WHERE namespace = :namespace AND embedding_dimension = {dimension}
                        AND alert_embedding IS NOT NULL AND expires_at > now()
                        AND ioc_set = CAST(:iocs AS text[])
                        AND (
                            SELECT n >= CAST(:overlap AS double precision) * (
                                cardinality(context_set)
                                + cardinality(CAST(:contexts AS text[])) - n
                            )
                            FROM (
                                SELECT count(*) AS n FROM unnest(context_set) AS c(item)
                                WHERE item = ANY(CAST(:contexts AS text[]))
                            ) AS intersection
                        )
                    ORDER BY distance
                    LIMIT 1
                )
                UPDATE {self._reports} AS cache
                SET hit_count = hit_count + 1, last_hit_at = now()
                FROM nearest
                WHERE cache.id = nearest.id AND cache.expires_at > now()
                    AND nearest.distance <= 1 - CAST(:threshold AS double precision)
                RETURNING cache.report_json, 1 - nearest.distance AS similarity
            """),
                    {
                        "namespace": key.version.namespace,
                        "embedding": json.dumps(vector),
                        "iocs": list(key.iocs),
                        "contexts": list(key.context),
                        "threshold": threshold,
                        "overlap": overlap,
                    },
                )
            ).first()
        return self._match(row[0], max(-1.0, min(1.0, float(row[1])))) if row else None

    async def save(
        self,
        key: CacheKey,
        report: TriageReport,
        vector: list[float] | None,
        ttl: int,
    ) -> None:
        """Store only redacted report JSON and digested or derived matching data."""
        async with self.engine.begin() as connection:
            await connection.execute(
                text(f"""
                INSERT INTO {self._reports} AS cache (
                    id, namespace, alert_embedding, ioc_set, context_set, report_json,
                    prompt_version, schema_version, model_config_id, embedding_model,
                    embedding_dimension, expires_at
                ) VALUES (
                    :id, :namespace, CAST(:embedding AS vector), CAST(:iocs AS text[]),
                    CAST(:contexts AS text[]), CAST(:report AS jsonb), :prompt_version,
                    :schema_version, :model_config_id, :embedding_model, :dimension,
                    now() + make_interval(secs => :ttl)
                ) ON CONFLICT (id) DO UPDATE SET
                    report_json = EXCLUDED.report_json,
                    alert_embedding = EXCLUDED.alert_embedding,
                    created_at = now(), expires_at = EXCLUDED.expires_at,
                    hit_count = 0, last_hit_at = NULL
                WHERE cache.expires_at <= now()
            """),
                {
                    "id": key.exact,
                    "namespace": key.version.namespace,
                    "embedding": json.dumps(vector) if vector is not None else None,
                    "iocs": list(key.iocs),
                    "contexts": list(key.context),
                    "report": report.model_dump_json(),
                    "prompt_version": key.version.prompt_version,
                    "schema_version": key.version.schema_version,
                    "model_config_id": key.version.model_config_id,
                    "embedding_model": key.version.embedding_model,
                    "dimension": key.version.dimension,
                    "ttl": ttl,
                },
            )

    async def tool_get(self, key: str) -> JsonValue:
        """Return an unexpired tool payload."""
        async with self.engine.connect() as connection:
            value = await connection.scalar(
                text(f"""
                SELECT result_json FROM {self._tools} WHERE key = :key AND expires_at > now()
            """),
                {"key": key},
            )
        return cast(JsonValue, json.loads(value) if isinstance(value, str) else value)

    async def tool_put(
        self,
        key: str,
        version: Version,
        tool: str,
        provider: str | None,
        value: JsonValue,
        ttl: int,
    ) -> None:
        """Save a reusable tool result with its configuration version."""
        async with self.engine.begin() as connection:
            await connection.execute(
                text(f"""
                INSERT INTO {self._tools} AS cache (
                    key, tool, provider, result_json, versions, expires_at
                ) VALUES (
                    :key, :tool, :provider, CAST(:result AS jsonb), CAST(:versions AS jsonb),
                    now() + make_interval(secs => :ttl)
                ) ON CONFLICT (key) DO UPDATE SET
                    result_json = EXCLUDED.result_json, expires_at = EXCLUDED.expires_at
                WHERE cache.expires_at <= now()
            """),
                {
                    "key": key,
                    "tool": tool,
                    "provider": provider,
                    "result": json.dumps(value),
                    "versions": json.dumps(vars(version)),
                    "ttl": ttl,
                },
            )
