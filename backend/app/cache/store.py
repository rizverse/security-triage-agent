"""Cache storage contract and deterministic in-memory implementation."""

import hashlib
import json
import math
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from pydantic import JsonValue

from app.domain.schemas import TriageReport


def digest(value: object) -> str:
    """Hash a canonical JSON representation without retaining raw input."""
    encoded = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode()).hexdigest()


@dataclass(frozen=True)
class Version:
    """All settings that make one set of cache entries compatible."""

    prompt_version: str
    schema_version: str
    model_config_id: str
    embedding_model: str
    dimension: int
    demo: bool

    @property
    def namespace(self) -> str:
        """Return the versioned storage namespace."""
        return digest(
            (
                self.prompt_version,
                self.schema_version,
                self.model_config_id,
                self.embedding_model,
                self.dimension,
                self.demo,
            )
        )


@dataclass(frozen=True)
class CacheKey:
    """Exact key plus digested indicator sets for guarded semantic retrieval."""

    version: Version
    alert_hash: str
    iocs: tuple[str, ...]
    context: tuple[str, ...]

    @property
    def exact(self) -> str:
        """Return a cache key with no unhashed alert content."""
        return digest((self.version.namespace, self.alert_hash))


@dataclass(frozen=True)
class Match:
    """A validated stored report and optional semantic similarity."""

    report: TriageReport
    similarity: float | None = None


class CacheStore(Protocol):
    """Report and tool-result operations shared by both cache backends."""

    async def exact(self, key: CacheKey) -> Match | None: ...
    async def nearest(
        self,
        key: CacheKey,
        vector: list[float],
        threshold: float,
        overlap: float,
    ) -> Match | None: ...
    async def save(
        self,
        key: CacheKey,
        report: TriageReport,
        vector: list[float] | None,
        ttl: int,
    ) -> None: ...
    async def tool_get(self, key: str) -> JsonValue: ...
    async def tool_put(
        self,
        key: str,
        version: Version,
        tool: str,
        provider: str | None,
        value: JsonValue,
        ttl: int,
    ) -> None: ...


@dataclass
class _Entry:
    key: CacheKey
    report: TriageReport
    vector: list[float] | None
    expires_at: datetime
    hit_count: int = 0
    last_hit_at: datetime | None = None


def utc_now() -> datetime:
    """Return UTC wall clock for expiration."""
    return datetime.now(UTC)


def _similarity(a: list[float], b: list[float]) -> float:
    return min(
        1.0, math.fsum(x * y for x, y in zip(a, b, strict=True)) / (math.hypot(*a) * math.hypot(*b))
    )


def _overlap(a: tuple[str, ...], b: tuple[str, ...]) -> float:
    left, right = set(a), set(b)
    return len(left & right) / len(left | right) if left or right else 1.0


class MemoryCache:
    """Keep offline cache state in memory and use an injectable expiration clock."""

    def __init__(self, clock: Callable[[], datetime] = utc_now) -> None:
        self._clock = clock
        self._reports: dict[str, _Entry] = {}
        self._tools: dict[str, tuple[JsonValue, datetime]] = {}

    def _hit(self, item: _Entry, score: float | None = None) -> Match:
        item.hit_count += 1
        item.last_hit_at = self._clock()
        return Match(item.report.model_copy(deep=True), score)

    async def exact(self, key: CacheKey) -> Match | None:
        """Return an exact, unexpired match."""
        item = self._reports.get(key.exact)
        if item is not None and item.key.iocs == key.iocs and item.expires_at > self._clock():
            return self._hit(item)
        return None

    async def nearest(
        self,
        key: CacheKey,
        vector: list[float],
        threshold: float,
        overlap: float,
    ) -> Match | None:
        """Rank eligible entries by exact cosine similarity."""
        now = self._clock()
        candidates = [
            (_similarity(vector, item.vector), identity, item)
            for identity, item in self._reports.items()
            if item.vector is not None
            and item.expires_at > now
            and item.key.version == key.version
            and item.key.iocs == key.iocs
            and _overlap(item.key.context, key.context) >= overlap
        ]
        if candidates:
            score, _, item = max(candidates, key=lambda match: (match[0], match[1]))
            if score >= threshold:
                return self._hit(item, score)
        return None

    async def save(
        self,
        key: CacheKey,
        report: TriageReport,
        vector: list[float] | None,
        ttl: int,
    ) -> None:
        """Save a redacted report."""
        self._reports[key.exact] = _Entry(
            key,
            report.model_copy(deep=True),
            vector,
            self._clock() + timedelta(seconds=ttl),
        )

    async def tool_get(self, key: str) -> JsonValue:
        """Return an unexpired tool result."""
        item = self._tools.get(key)
        return item[0] if item is not None and item[1] > self._clock() else None

    async def tool_put(
        self,
        key: str,
        version: Version,
        tool: str,
        provider: str | None,
        value: JsonValue,
        ttl: int,
    ) -> None:
        """Save a redacted tool result."""
        self._tools[key] = (value, self._clock() + timedelta(seconds=ttl))
