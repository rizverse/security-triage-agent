import io
import json
import logging
from uuid import UUID, uuid4

import httpx
import pytest
import respx
from sqlalchemy.pool import NullPool

from app.agent.orchestrator import AgentOrchestrator
from app.api.routes_samples import list_samples
from app.config import Settings
from app.db.session import asyncpg_options, trace_engine
from app.domain.enums import ReportStatus, TraceStepStatus, TraceStepType
from app.domain.schemas import Alert
from app.llm.metrics import InMemoryMetrics
from app.main import create_app
from app.observability.logging import logger
from app.observability.otel import get_tracer
from app.observability.redaction import REDACTED, TRUNCATED, Redactor
from app.observability.store import MemoryTraceStore, StoredTrace
from scripts.replay_trace import replay

_SAMPLES = list_samples()


def _settings(**overrides: object) -> Settings:
    return Settings.model_validate({"llm_providers": "mock", "database_url": None, **overrides})


@pytest.mark.asyncio
@pytest.mark.parametrize("sample", _SAMPLES, ids=[sample.id for sample in _SAMPLES])
async def test_file_roundtrip_replays_all_samples(sample: Alert) -> None:
    store = MemoryTraceStore()
    with respx.mock(assert_all_called=False) as http:
        result = await AgentOrchestrator(_settings(), store=store).run(sample)
        trace = await store.get(result.trace.trace_id)
        assert trace is not None
        exported = StoredTrace.model_validate_json(trace.model_dump_json())
        await replay(exported)
    assert not http.calls


@pytest.mark.asyncio
async def test_full_trace_matches_usage_and_nesting() -> None:
    metrics = InMemoryMetrics()
    agent = AgentOrchestrator(_settings(), metrics=metrics)
    result = await agent.run(_SAMPLES[0])
    steps = {step.step_id: step for step in result.trace.steps}
    assert result.report.status == "complete"
    assert {step.type for step in steps.values()} == {
        "sanitizer",
        "cache",
        "llm",
        "tool",
        "validation",
    }
    assert all(step.duration_ms >= 0 and step.started_at.tzinfo for step in steps.values())
    for step in steps.values():
        if step.type in {TraceStepType.TOOL, TraceStepType.VALIDATION}:
            assert steps[step.parent_id].type == "llm"
        if step.type == TraceStepType.LLM:
            assert step.inputs is not None and isinstance(step.outputs, dict)
            assert step.cost_usd == 0 and step.tokens_in and step.tokens_out
    assert result.report.meta.total_tokens == sum(
        (step.tokens_in or 0) + (step.tokens_out or 0) for step in steps.values()
    )
    assert sum(metrics.snapshot().trace_steps.values()) == len(steps)


@pytest.mark.asyncio
async def test_broken_db_uses_safe_logs_and_still_returns_report() -> None:
    output = io.StringIO()
    handler = logging.StreamHandler(output)
    logger.addHandler(handler)
    metrics = InMemoryMetrics()
    try:
        result = await AgentOrchestrator(
            _settings(database_url="not a database URL"), metrics=metrics
        ).run(_SAMPLES[0])
    finally:
        logger.removeHandler(handler)
    assert result.report.status == "complete"
    assert metrics.snapshot().trace_persist_failures == 1
    logs = [json.loads(line) for line in output.getvalue().splitlines()]
    assert [row["event"] for row in logs][-2:] == ["trace_persist_failed", "triage_run"]
    assert all(row["trace_id"] == str(result.report.meta.trace_id) for row in logs)
    assert [row["step_id"] for row in logs if row["event"] == "trace_step"] == [
        step.step_id for step in result.trace.steps
    ]


@pytest.mark.asyncio
async def test_triage_and_trace_api() -> None:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(_settings(api_keys="trace-test-key"))),
        base_url="http://test",
        headers={"X-API-Key": "trace-test-key"},
    ) as client:
        ids = []
        for sample in _SAMPLES[:2]:
            response = await client.post("/api/v1/triage", json=sample.model_dump(mode="json"))
            assert response.status_code == 200
            report = response.json()
            trace_id = report["meta"]["trace_id"]
            assert UUID(trace_id).version == 4
            ids.append(trace_id)
            detail = await client.get(f"/api/v1/traces/{trace_id}")
            assert detail.status_code == 200 and detail.json()["report"] == report
            assert any(step["children"] for step in detail.json()["steps"] if step["type"] == "llm")
        page = (await client.get("/api/v1/traces?limit=1&status=complete")).json()
        assert page["items"][0]["trace_id"] == ids[-1] and page["next_offset"] == 1
        next_page = (await client.get("/api/v1/traces?limit=1&offset=1")).json()
        assert next_page["items"][0]["trace_id"] == ids[0] and next_page["next_offset"] is None
        assert (await client.get("/api/v1/traces?status=failed")).json()["items"] == []
        assert (await client.get(f"/api/v1/traces/{uuid4()}")).status_code == 404
        rejected = await client.post("/api/v1/triage", json={"raw_text": "x" * 21000})
        assert rejected.status_code == 422 and len(rejected.text) < 1000


@pytest.mark.parametrize("pooled", [False, True])
def test_asyncpg_options_for_direct_and_pooled(pooled: bool) -> None:
    host = "example-pooler" if pooled else "example-direct"
    url = f"postgresql://test@{host}.example.invalid/app?sslmode=require&channel_binding=require"
    parsed, options = asyncpg_options(url)
    assert parsed.host == f"{host}.example.invalid"
    assert parsed.drivername == "postgresql+asyncpg" and not parsed.query
    assert options["ssl"] == "require"
    assert options["statement_cache_size"] == options["prepared_statement_cache_size"] == 0
    assert options["prepared_statement_name_func"]() != options["prepared_statement_name_func"]()
    assert isinstance(trace_engine(url).pool, NullPool)


def test_redaction_patterns_and_size(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SAMPLE_PASSWORD", "local-fixture")
    planted = [
        "local-fixture",
        "sk-" + "k" * 22,
        "ghp_" + "g" * 24,
        "github_pat_" + "p" * 24,
        "xoxb-" + "x" * 20,
        "AKIA" + "A" * 16,
        "napi_" + "n" * 24,
        "short-fixture-bearer",
        "eyJabcdefgh.eyJabcdefgh.signature",
        "B" * 64,
        "dEaDbEeF" * 5,
        "private@example.invalid",
        "db-fixture",
        "url-fixture",
    ]
    inputs = [
        *planted[:-4],
        "Bearer " + planted[7],
        *planted[8:11],
        "private@example.invalid",
        "postgresql://test:db-fixture@database.invalid/db?sslmode=require",
        "https://test:url-fixture@network.invalid",
    ]
    # Bearer strings only qualify when carried by their authorization scheme.
    inputs.remove(planted[7])
    safe = Redactor(emails=True).json({"payload": inputs, "api_key": "arbitrary"})
    text = json.dumps(safe)
    assert not any(value in text for value in planted)
    assert "postgresql://***" in text and REDACTED in text
    assert Redactor().text("user@example.invalid") == "user@example.invalid"
    bounded = Redactor().json({"tag": '\\"é\n' * 100}, 60)
    assert isinstance(bounded, str) and bounded.endswith(TRUNCATED)
    assert len(json.dumps(bounded, ensure_ascii=False)) <= 60


def test_optional_otel_off_and_spans() -> None:
    assert not Settings().otel_enabled and get_tracer(False) is None
    pytest.importorskip("opentelemetry.sdk")
    from datetime import UTC, datetime

    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    from app.agent.recorder import Step
    from app.observability.tracer import TraceRecorder

    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    trace_id = uuid4()
    recorder = TraceRecorder(
        trace_id, _settings(), InMemoryMetrics(), tracer=provider.get_tracer("test")
    )
    now = datetime.now(UTC)
    parent_id = recorder.record(Step(TraceStepType.LLM, "plan", now, 5, TraceStepStatus.SUCCESS))
    recorder.record(
        Step(
            TraceStepType.TOOL,
            "parse",
            now,
            2,
            TraceStepStatus.SUCCESS,
            parent_id=parent_id,
        )
    )
    recorder.finish(ReportStatus.COMPLETE)
    parent, child, root = exporter.get_finished_spans()
    assert parent.context is not None and child.parent == parent.context
    assert parent.parent == root.context
    assert child.attributes["triage.trace_id"] == str(trace_id)
    assert child.end_time - child.start_time == 2_000_000
    provider.shutdown()
