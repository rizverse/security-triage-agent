"""In-process counters for model reliability with a replaceable registry interface."""

from collections import Counter, deque
from math import ceil
from threading import Lock
from typing import Literal, Protocol

from pydantic import Field

from app.domain.enums import TraceStepType
from app.domain.schemas import DomainModel

type CounterName = Literal[
    "validation_failures",
    "repairs_attempted",
    "repairs_succeeded",
    "llm_fallbacks",
    "circuit_opens",
    "failed_runs",
    "partial_runs",
    "trace_persist_failures",
    "cache_exact_hits",
    "cache_semantic_hits",
    "cache_misses",
    "cache_bypasses",
    "cache_errors",
    "tool_cache_hits",
    "tool_cache_misses",
]


class MetricsSnapshot(DomainModel):
    """Current cumulative counters and terminal model errors by provider and code."""

    validation_failures: int = 0
    repairs_attempted: int = 0
    repairs_succeeded: int = 0
    llm_fallbacks: int = 0
    circuit_opens: int = 0
    failed_runs: int = 0
    partial_runs: int = 0
    trace_persist_failures: int = 0
    cache_exact_hits: int = 0
    cache_semantic_hits: int = 0
    cache_misses: int = 0
    cache_bypasses: int = 0
    cache_errors: int = 0
    tool_cache_hits: int = 0
    tool_cache_misses: int = 0
    tokens_saved: int = 0
    usd_saved: float = 0
    triage_runs: int = 0
    total_latency_ms: float = 0
    latency_sample_size: int = 0
    p50_latency_ms: float | None = None
    p95_latency_ms: float | None = None
    runs_with_fallback: int = 0
    runs_with_validation_failure: int = 0
    trace_steps: dict[TraceStepType, int] = Field(default_factory=dict)
    provider_errors: dict[str, dict[str, int]] = Field(default_factory=dict)


class MetricsRegistry(Protocol):
    """Counter sink for the reliability layer."""

    def increment(self, counter: CounterName) -> None:
        """Increment one reliability counter."""
        ...

    def provider_error(self, provider: str, code: str) -> None:
        """Count a candidate's terminal error."""
        ...

    def trace_step(self, kind: TraceStepType) -> None:
        """Count a recorded step."""
        ...

    def cache_savings(self, tokens: int, usd: float) -> None:
        """Count savings reported by a cache hit."""
        ...

    def record_run(self, latency_ms: float, fallback: bool, validation_failed: bool) -> None:
        """Count one completed run and its observed outcomes."""
        ...

    def snapshot(self) -> MetricsSnapshot:
        """Return a detached snapshot."""
        ...


class InMemoryMetrics:
    """Hold counters for one process."""

    def __init__(self) -> None:
        self._counts: Counter[CounterName] = Counter()
        self._providers: dict[str, Counter[str]] = {}
        self._steps: Counter[TraceStepType] = Counter()
        self._lock = Lock()
        self._tokens_saved = 0
        self._latency = 0.0
        self._recent_latency: deque[float] = deque(maxlen=512)
        self._runs = self._fallback_runs = self._invalid_runs = 0
        self._usd_saved = 0.0

    def increment(self, counter: CounterName) -> None:
        """Increment a reliability counter."""
        with self._lock:
            self._counts[counter] += 1

    def provider_error(self, provider: str, code: str) -> None:
        """Count one terminal error for a provider."""
        with self._lock:
            self._providers.setdefault(provider, Counter())[code] += 1

    def cache_savings(self, tokens: int, usd: float) -> None:
        """Count savings from a previously completed run."""
        with self._lock:
            self._tokens_saved += tokens
            self._usd_saved += usd

    def record_run(self, latency_ms: float, fallback: bool, validation_failed: bool) -> None:
        """Update the run aggregates using the measured report duration."""
        with self._lock:
            self._runs += 1
            self._latency += latency_ms
            self._recent_latency.append(latency_ms)
            self._fallback_runs += int(fallback)
            self._invalid_runs += int(validation_failed)

    def snapshot(self) -> MetricsSnapshot:
        """Return an independent snapshot of the current counters."""
        with self._lock:
            ordered = sorted(self._recent_latency)
            size = len(ordered)
            return MetricsSnapshot.model_validate(
                {
                    **dict(self._counts),
                    "tokens_saved": self._tokens_saved,
                    "usd_saved": self._usd_saved,
                    "triage_runs": self._runs,
                    "total_latency_ms": self._latency,
                    "latency_sample_size": size,
                    "p50_latency_ms": ordered[ceil(size * 0.5) - 1] if size else None,
                    "p95_latency_ms": ordered[ceil(size * 0.95) - 1] if size else None,
                    "runs_with_fallback": self._fallback_runs,
                    "runs_with_validation_failure": self._invalid_runs,
                    "trace_steps": dict(self._steps),
                    "provider_errors": {
                        name: dict(counts) for name, counts in self._providers.items()
                    },
                }
            )

    def trace_step(self, kind: TraceStepType) -> None:
        """Count a recorded step."""
        with self._lock:
            self._steps[kind] += 1


llm_metrics = InMemoryMetrics()


def metrics_snapshot() -> MetricsSnapshot:
    """Read the process-level reliability metrics."""
    return llm_metrics.snapshot()
