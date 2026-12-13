"""Dashboard metrics are derived from measured runs."""

from app.llm.metrics import InMemoryMetrics


def test_latency_percentiles_are_nullable_and_use_bounded_recent_runs() -> None:
    registry = InMemoryMetrics()
    empty = registry.snapshot()
    assert empty.p50_latency_ms is None and empty.p95_latency_ms is None
    for latency in range(1, 551):
        registry.record_run(float(latency), fallback=False, validation_failed=False)
    summary = registry.snapshot()
    assert summary.latency_sample_size == 512
    assert summary.p50_latency_ms == 294
    assert summary.p95_latency_ms == 525
    assert summary.triage_runs == 550
