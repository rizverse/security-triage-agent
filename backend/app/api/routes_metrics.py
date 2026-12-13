"""Authenticated summary of the current worker's triage metrics."""

from fastapi import APIRouter

from app.api.problems import problem_responses
from app.domain.schemas import DomainModel
from app.llm.metrics import MetricsRegistry, MetricsSnapshot


class MetricsSummary(DomainModel):
    """Ratios, measured average latency, and underlying cumulative counters."""

    scope: str = "process"
    cache_hit_rate: float
    tokens_saved: int
    usd_saved: float
    avg_latency_ms: float
    p50_latency_ms: float | None
    p95_latency_ms: float | None
    latency_sample_size: int
    fallback_rate: float
    validation_repair_rate: float
    counters: MetricsSnapshot


def _ratio(count: float, total: int) -> float:
    return count / total if total else 0.0


def metrics_router(metrics: MetricsRegistry) -> APIRouter:
    """Expose the process-level registry used by both API and demo triage."""
    router = APIRouter(prefix="/api/v1/metrics", tags=["Metrics"])

    @router.get("/summary", responses=problem_responses(401, 429, 503))
    async def summary() -> MetricsSummary:
        """Return cache and reliability metrics."""
        values = metrics.snapshot()
        hits = values.cache_exact_hits + values.cache_semantic_hits
        return MetricsSummary(
            cache_hit_rate=_ratio(hits, hits + values.cache_misses),
            tokens_saved=values.tokens_saved,
            usd_saved=values.usd_saved,
            avg_latency_ms=_ratio(values.total_latency_ms, values.triage_runs),
            p50_latency_ms=values.p50_latency_ms,
            p95_latency_ms=values.p95_latency_ms,
            latency_sample_size=values.latency_sample_size,
            fallback_rate=_ratio(values.runs_with_fallback, values.triage_runs),
            validation_repair_rate=_ratio(
                values.repairs_succeeded,
                values.runs_with_validation_failure,
            ),
            counters=values,
        )

    return router
