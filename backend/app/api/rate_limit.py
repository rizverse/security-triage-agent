"""Atomic fixed-window request budgets for local and multi-instance API use."""

import math
import re
import time
from collections.abc import Callable
from functools import cached_property
from threading import Lock
from typing import Protocol

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.config import Settings
from app.db.session import trace_engine


class RateLimiter(Protocol):
    """Consume a slot, or return seconds before the next admission."""

    async def consume(self, scope: str, subject: str, limit: int, window_s: int) -> int | None: ...
    async def ready(self) -> None: ...


class MemoryRateLimiter:
    """Keep local counters for the current fixed window."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._counts: dict[str, tuple[int, dict[str, int]]] = {}
        self._lock = Lock()

    async def consume(self, scope: str, subject: str, limit: int, window_s: int) -> int | None:
        """Consume one local slot atomically."""
        now = self._clock()
        window = int(now // window_s)
        with self._lock:
            previous, counts = self._counts.get(scope, (-1, {}))
            if previous != window:
                counts = {}
                self._counts[scope] = (window, counts)
            used = counts.get(subject, 0)
            if used >= limit:
                return max(1, math.ceil((window + 1) * window_s - now))
            counts[subject] = used + 1
        return None

    async def ready(self) -> None:
        """The in-process limiter has no external dependencies."""


class PostgresRateLimiter:
    """Share request budgets using PostgreSQL time and an atomic upsert."""

    def __init__(
        self,
        database_url: str,
        *,
        schema: str = "public",
        engine: AsyncEngine | None = None,
    ) -> None:
        if not re.fullmatch(r"[a-z_][a-z0-9_]*", schema):
            raise ValueError("Invalid rate-limit schema")
        self._url = database_url
        self._engine = engine
        self._table = f'"{schema}".api_rate_limits'

    @cached_property
    def engine(self) -> AsyncEngine:
        """Create connection options on first access."""
        return self._engine if self._engine is not None else trace_engine(self._url)

    async def consume(self, scope: str, subject: str, limit: int, window_s: int) -> int | None:
        """Consume one slot across all instances."""
        async with self.engine.begin() as conn:
            row = (
                await conn.execute(
                    text(f"""
                WITH tick AS (
                    SELECT CAST(EXTRACT(EPOCH FROM statement_timestamp()) AS double precision)
                               AS now,
                           CAST(:seconds AS integer) AS seconds
                ), slot AS (
                    SELECT floor(now / seconds)::bigint * seconds AS start, now, seconds FROM tick
                ), admitted AS (
                    INSERT INTO {self._table} AS counter (scope, subject, window_start, hits)
                    SELECT :scope, :subject, start, 1 FROM slot
                    ON CONFLICT (scope, subject) DO UPDATE
                    SET hits = CASE WHEN counter.window_start = EXCLUDED.window_start
                                   THEN counter.hits + 1 ELSE 1 END,
                        window_start = EXCLUDED.window_start
                    WHERE counter.window_start < EXCLUDED.window_start OR
                          (counter.window_start = EXCLUDED.window_start
                           AND counter.hits < :limit)
                    RETURNING 1
                )
                SELECT EXISTS (SELECT 1 FROM admitted),
                       greatest(1, ceil(start + seconds - now))::integer
                FROM slot
            """),
                    {"scope": scope, "subject": subject, "limit": limit, "seconds": window_s},
                )
            ).one()
        return None if bool(row[0]) else int(row[1])

    async def ready(self) -> None:
        """Check that the migration and connection are available."""
        async with self.engine.connect() as conn:
            await conn.execute(text(f"SELECT 1 FROM {self._table} LIMIT 1"))


def build_rate_limiter(settings: Settings) -> RateLimiter:
    """Use shared Postgres limits whenever a runtime URL is configured."""
    url = settings.database_url
    if url is not None and url.get_secret_value().strip():
        return PostgresRateLimiter(url.get_secret_value())
    return MemoryRateLimiter()
