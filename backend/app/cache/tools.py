"""Run-scoped tool caching without storing raw arguments."""

import asyncio
import logging
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from app.cache.store import CacheStore, Version, digest
from app.config import Settings
from app.domain.schemas import ToolResult
from app.llm.metrics import MetricsRegistry
from app.observability.logging import emit
from app.observability.redaction import Redactor


@dataclass(frozen=True)
class ToolCache:
    """Cache policy shared by executor calls in one triage run."""

    store: CacheStore
    version: Version
    settings: Settings
    metrics: MetricsRegistry
    redactor: Redactor

    def _error(self, operation: str, error: Exception) -> None:
        self.metrics.increment("cache_errors")
        emit(
            self.settings.log_level,
            "cache_error",
            level=logging.ERROR,
            operation=operation,
            error_type=type(error).__name__,
        )

    async def execute[Envelope: ToolResult[Any]](
        self,
        tool: str,
        chain: tuple[str, ...],
        args: object,
        schema: type[Envelope],
        invoke: Callable[[], Awaitable[Envelope]],
    ) -> Envelope:
        """Reuse validated successful results and ignore unavailable or degraded outcomes."""
        key = digest((self.version.namespace, tool, chain, args))
        try:
            async with asyncio.timeout(self.settings.tool_timeout_s):
                value = await self.store.tool_get(key)
                if value is not None:
                    cached = schema.model_validate(value)
                    if _reusable(cached):
                        self.metrics.increment("tool_cache_hits")
                        return cached.model_copy(update={"cached": True, "latency_ms": 0})
        except Exception as error:
            self._error("tool_lookup", error)

        self.metrics.increment("tool_cache_misses")
        result = await invoke()
        if _reusable(result):
            ttl = (
                self.settings.cache_mitre_ttl_s
                if tool == "retrieve_mitre_techniques"
                else (self.settings.cache_reputation_ttl_s)
            )
            try:
                async with asyncio.timeout(self.settings.tool_timeout_s):
                    safe = self.redactor.json(result.model_dump(mode="json"))
                    checked = schema.model_validate(safe)
                    await self.store.tool_put(
                        key,
                        self.version,
                        tool,
                        result.provider,
                        checked.model_dump(mode="json"),
                        ttl,
                    )
            except Exception as error:
                self._error("tool_write", error)
        return result


def _reusable(result: ToolResult[Any]) -> bool:
    data = result.data
    return (
        result.ok
        and result.error is None
        and not result.from_fallback
        and data is not None
        and getattr(data, "verdict", None) not in {"unknown", "unavailable"}
        and getattr(data, "matches", None) != []
    )


_current: ContextVar[ToolCache | None] = ContextVar("tool_result_cache", default=None)


def current_tool_cache() -> ToolCache | None:
    """Return the cache active for the current tool execution."""
    return _current.get()


@contextmanager
def tool_cache_context(cache: ToolCache | None) -> Iterator[None]:
    """Share a cache across one asynchronous triage request."""
    token = _current.set(cache)
    try:
        yield
    finally:
        _current.reset(token)
