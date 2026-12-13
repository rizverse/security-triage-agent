"""Versioned report cache decisions and embedding selection."""

import asyncio
import logging
from collections.abc import Sequence
from dataclasses import dataclass
from typing import get_args

import httpx

from app.cache.normalize import NormalizedAlert
from app.cache.postgres import PostgresCache
from app.cache.store import CacheKey, CacheStore, Match, MemoryCache, Version, digest
from app.config import Settings
from app.domain.enums import ReportStatus
from app.domain.schemas import TriageReport
from app.llm.factory import Candidate
from app.llm.metrics import MetricsRegistry
from app.observability.logging import emit
from app.observability.redaction import Redactor
from app.tools.mitre.embeddings import FakeEmbedder, configured_embedder, validate_vector

SCHEMA_VERSION: str = get_args(TriageReport.model_fields["schema_version"].annotation)[0]


@dataclass(frozen=True)
class Probe:
    """Cache lookup outcome and reusable embedding for a cache miss."""

    key: CacheKey
    vector: list[float] | None = None
    match: Match | None = None


def build_cache(settings: Settings) -> CacheStore:
    """Use the runtime Postgres URL when configured."""
    url = settings.database_url
    if url is not None and url.get_secret_value().strip():
        return PostgresCache(url.get_secret_value())
    return MemoryCache()


def cache_version(
    settings: Settings,
    candidates: Sequence[Candidate],
    prompt_version: str,
) -> Version:
    """Partition by actual candidate order, tool configuration, and embedding space."""
    chain = sorted(candidates, key=lambda candidate: candidate.demo)
    demo = chain[0].demo
    key = settings.openai_api_key
    hosted = (
        not demo
        and settings.embedding_provider != "fake"
        and bool(key and key.get_secret_value().strip())
    )
    model_config_id = digest(
        (
            settings.llm_providers,
            [(item.provider, item.label, item.demo) for item in chain],
            settings.mitre_version,
            bool(settings.database_url and not demo),
            tuple(
                bool(k and k.get_secret_value().strip())
                for k in (
                    settings.abuseipdb_api_key,
                    settings.virustotal_api_key,
                    settings.urlhaus_auth_key,
                )
            ),
        )
    )
    return Version(
        prompt_version,
        SCHEMA_VERSION,
        model_config_id,
        f"openai:{settings.embedding_model}" if hosted else FakeEmbedder.model_id,
        settings.cache_embedding_dimension,
        demo,
    )


class ReportCache:
    """Check exact and semantic caches while degrading safely on storage faults."""

    def __init__(
        self,
        store: CacheStore,
        settings: Settings,
        version: Version,
        metrics: MetricsRegistry,
    ) -> None:
        self.store = store
        self.settings = settings
        self.version = version
        self.metrics = metrics

    def _error(self, operation: str, error: Exception) -> None:
        self.metrics.increment("cache_errors")
        emit(
            self.settings.log_level,
            "cache_error",
            level=logging.ERROR,
            operation=operation,
            error_type=type(error).__name__,
        )

    async def _embed(self, text: str) -> list[float]:
        dimension = self.version.dimension
        if self.version.embedding_model == FakeEmbedder.model_id:
            embedder = FakeEmbedder(dimension)
            (vector,) = await embedder.embed([text])
        else:
            async with httpx.AsyncClient(
                timeout=self.settings.tool_timeout_s, trust_env=False
            ) as client:
                hosted = configured_embedder(self.settings, client, dimension=dimension)
                (vector,) = await hosted.embed([text])
        return validate_vector(vector, dimension)

    async def lookup(self, item: NormalizedAlert, redactor: Redactor) -> Probe:
        """Look up an exact hit before embedding for a semantic search."""
        key = CacheKey(
            self.version,
            item.alert_hash,
            tuple(sorted(digest(ioc) for ioc in item.protected_iocs)),
            tuple(sorted(digest(ioc) for ioc in item.contextual_iocs)),
        )
        vector = None
        try:
            async with asyncio.timeout(self.settings.tool_timeout_s):
                exact = await self.store.exact(key)
                if exact is not None:
                    self._validate(exact)
                    return Probe(key, match=exact)
                vector = await self._embed(redactor.text(item.normalized_text) or "")
                semantic = await self.store.nearest(
                    key,
                    vector,
                    self.settings.cache_similarity_threshold,
                    self.settings.cache_ioc_min_overlap,
                )
                if semantic is not None:
                    self._validate(semantic)
                    return Probe(key, vector, semantic)
        except Exception as error:
            self._error("report_lookup", error)
        return Probe(key, vector)

    def _validate(self, match: Match) -> None:
        report = match.report
        if (
            report.status != ReportStatus.COMPLETE
            or report.meta.demo_mode != self.version.demo
            or report.meta.prompt_version != self.version.prompt_version
            or report.schema_version != self.version.schema_version
        ):
            raise ValueError("Incompatible cached report")

    async def save(self, probe: Probe, report: TriageReport) -> None:
        """Persist a fully validated and redacted completed run."""
        if (
            report.status != ReportStatus.COMPLETE
            or report.meta.demo_mode != self.version.demo
            or report.schema_version != self.version.schema_version
            or report.meta.prompt_version != self.version.prompt_version
        ):
            return
        try:
            async with asyncio.timeout(self.settings.tool_timeout_s):
                await self.store.save(probe.key, report, probe.vector, self.settings.cache_ttl_s)
        except Exception as error:
            self._error("report_write", error)
