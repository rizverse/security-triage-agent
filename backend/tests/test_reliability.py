"""Offline fault injection across the actual LangChain structured-output path."""

import io
import json
import logging
import random
import time
from collections.abc import Callable
from typing import Any, override

import anthropic
import httpx
import openai
import pytest
from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import Field

from app.agent.orchestrator import AgentOrchestrator, TriageRun
from app.agent.repair import invalid_report
from app.api.routes_samples import list_samples
from app.config import Settings
from app.domain.schemas import TriageReport
from app.domain.validators import validate_report
from app.llm.factory import Candidate
from app.llm.failures import FailureKind, classify_failure
from app.llm.metrics import InMemoryMetrics
from app.llm.mock_llm import MockLLM
from app.observability.logging import logger
from app.observability.store import MemoryTraceStore
from app.observability.tracer import TraceCallbackHandler
from app.tools.mitre.index import fixture_index
from scripts.run_triage import print_run

_SAMPLES = {item.id: item for item in list_samples()}
_SAMPLE = _SAMPLES["ssh-brute-force"]
_MARKER = "phase4-fixture-secret-do-not-retain"
_TRACE_ALERT_SECRET = "ghp_" + "T" * 30
_TRACE_TOOL_SECRET = "sk-" + "V" * 20
_TRACE_MODEL_SECRET = "napi_" + "M" * 24
_TRACE_DB_PASSWORD = "test-fixture-db-password"


class FaultyLLM(MockLLM):
    """Inject faults per planning or structured call while using the real mock tool history."""

    faults: list[str] = Field(default_factory=list)
    planning_faults: list[str] = Field(default_factory=list)
    repair_prompts: list[str] = Field(default_factory=list)
    final_calls: int = 0
    advance_clock: Callable[[], None] | None = None

    @override
    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        final = "TriageReport" in kwargs.get("mock_tools", ())
        if final:
            self.final_calls += 1
            if "REPAIR_DATA" in str(messages[-1].content):
                self.repair_prompts.append(str(messages[-1].content))
        queue = self.faults if final else self.planning_faults
        fault = queue.pop(0) if queue else "valid"
        if fault == "timeout":
            raise httpx.ReadTimeout("fixture timeout")
        if fault == "connection":
            raise httpx.ConnectError("fixture connection error")
        if fault == "programmer":
            raise TypeError("fixture programmer error")
        if fault == "unknown":
            raise RuntimeError("fixture unexpected provider exception")
        if fault == "secrets":
            raise RuntimeError(
                f"postgresql://fixture:{_TRACE_DB_PASSWORD}@example.invalid/db "
                "Bearer trace-fixture-credential"
            )
        if fault.isdecimal():
            request = httpx.Request("POST", "https://provider.example.test")
            raise httpx.HTTPStatusError(
                "fixture HTTP error",
                request=request,
                response=httpx.Response(int(fault), request=request),
            )

        if fault == "elapse" and self.advance_clock:
            self.advance_clock()
        result = super()._generate(messages, stop, run_manager, **kwargs)
        message = result.generations[0].message
        assert isinstance(message, AIMessage)
        if not final or fault == "valid":
            return result
        if fault == "invalid_json":
            raw = '{"password":"' + _MARKER + '","summary":"' + "x" * 9000
            message = AIMessage(
                content="",
                invalid_tool_calls=[
                    {
                        "id": "malformed",
                        "name": "TriageReport",
                        "args": raw,
                        "error": "invalid JSON",
                        "type": "invalid_tool_call",
                    }
                ],
                usage_metadata=message.usage_metadata,
            )
        else:
            (call,) = message.tool_calls
            payload = call["args"]
            if fault == "missing":
                del payload["summary"]
            elif fault == "mitre":
                payload["mitre"] = [
                    {
                        "technique_id": "T9999",
                        "name": "Invented",
                        "tactic": "execution",
                        "rationale": "Test fault",
                        "evidence_ref": "s2",
                    }
                ]
            elif fault == "evidence":
                payload["iocs"] = [
                    {
                        "type": "ip",
                        "value": "192.0.2.5",
                        "reputation": "unknown",
                        "evidence_ref": "s999",
                    }
                ]
            elif fault == "secret_output":
                payload["summary"] = "Model saw " + _TRACE_MODEL_SECRET
        return ChatResult(generations=[ChatGeneration(message=message)])


def _candidate(provider: str, model: MockLLM) -> Candidate:
    return Candidate(provider, f"{provider}:test", model, demo=provider == "mock")


def _agent(
    candidates: list[Candidate],
    metrics: InMemoryMetrics,
    *,
    clock: Callable[[], float] = time.monotonic,
    **overrides: Any,
) -> AgentOrchestrator:
    settings = Settings(**overrides).model_copy(
        update={
            "database_url": None,
            "abuseipdb_api_key": None,
            "virustotal_api_key": None,
            "urlhaus_auth_key": None,
            "openai_api_key": None,
        }
    )
    return AgentOrchestrator(settings, candidates=candidates, metrics=metrics, clock=clock)


def _tools(result: TriageRun) -> list[str]:
    return [
        step.name for step in result.trace.steps if step.type == "tool" and step.status != "skipped"
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("fault", "detail"),
    [
        ("invalid_json", "invalid JSON"),
        ("missing", "summary"),
        ("mitre", "T9999"),
        ("evidence", "evidence_ref"),
    ],
)
async def test_exact_feedback_repairs_invalid_report(fault: str, detail: str) -> None:
    metrics = InMemoryMetrics()
    model = FaultyLLM(faults=[fault, "valid"])
    run = await _agent([_candidate("primary", model)], metrics).run(_SAMPLE)
    assert run.report.status == "complete", run.report.limitations
    assert not run.report.meta.from_fallback
    assert run.raw_last_output is None
    assert not run.validation_errors
    assert len(model.repair_prompts) == 1 and detail in model.repair_prompts[0]
    assert _MARKER not in model.repair_prompts[0]
    assert validate_report(
        run.report,
        {step.step_id for step in run.trace.steps if step.type == "tool"},
        await fixture_index().allowed_technique_ids(),
    )
    counts = metrics.snapshot()
    assert (counts.validation_failures, counts.repairs_attempted, counts.repairs_succeeded) == (
        1,
        1,
        1,
    )
    assert counts.llm_fallbacks == counts.failed_runs == counts.partial_runs == 0
    assert [step.name for step in run.trace.steps if step.type == "tool"] == [
        "parse_logs",
        "lookup_ip_reputation",
        "retrieve_mitre_techniques",
    ]


@pytest.mark.asyncio
async def test_exhaustion_falls_back_using_the_same_tool_results() -> None:
    metrics = InMemoryMetrics()
    primary = FaultyLLM(faults=["missing"] * 3)
    secondary = FaultyLLM()
    run = await _agent(
        [_candidate("primary", primary), _candidate("secondary", secondary)],
        metrics,
        clock=time.perf_counter,
    ).run(_SAMPLE)
    assert run.report.status == "complete" and run.report.meta.from_fallback
    assert run.report.meta.model == "secondary:test"
    assert primary.final_calls == 3 and secondary.final_calls == 1
    assert _tools(run) == ["parse_logs", "lookup_ip_reputation", "retrieve_mitre_techniques"]
    (route,) = [
        step for step in run.trace.steps if step.type == "router" and step.name == "fallback"
    ]
    assert route.inputs == {"from_model": "primary:test", "to_model": "secondary:test"}
    assert route.fallback_reason == "repair_exhausted"
    steps = {step.step_id: step for step in run.trace.steps}
    repairs = [step for step in steps.values() if step.type == "repair"]
    assert len(repairs) == 2
    assert steps[route.parent_id].name == "repair"
    assert all(steps[step.parent_id].name == "repair" for step in repairs)
    assert all(step.duration_ms > 0 for step in repairs)
    counts = metrics.snapshot()
    assert (counts.validation_failures, counts.repairs_attempted, counts.repairs_succeeded) == (
        3,
        2,
        0,
    )
    assert counts.provider_errors == {"primary": {"repair_exhausted": 1}}
    assert counts.llm_fallbacks == 1


@pytest.mark.asyncio
async def test_failed_report_stores_only_a_bounded_redacted_preview() -> None:
    metrics = InMemoryMetrics()
    run = await _agent(
        [
            _candidate("primary", FaultyLLM(faults=["invalid_json"])),
            _candidate("secondary", FaultyLLM(faults=["invalid_json"])),
        ],
        metrics,
        llm_repair_attempts=0,
    ).run(_SAMPLE)
    assert TriageReport.model_validate_json(run.report.model_dump_json()).status == "failed"
    assert run.report.meta.from_fallback and run.report.mitre == []
    assert run.raw_last_output and len(run.raw_last_output) <= 4096
    assert "[REDACTED]" in run.raw_last_output and _MARKER not in run.model_dump_json()
    assert any("invalid JSON" in item for item in run.validation_errors)
    counts = metrics.snapshot()
    assert counts.failed_runs == 1 and counts.llm_fallbacks == 1
    assert counts.validation_failures == 2 and counts.repairs_attempted == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("fault", "code"),
    [
        ("429", "http_429"),
        ("timeout", "timeout"),
        ("503", "http_503"),
        ("401", "http_401"),
        ("403", "http_403"),
        ("connection", "connection_error"),
        ("unknown", "provider_error"),
    ],
)
async def test_transport_fallback_mid_run_uses_original_evidence(fault: str, code: str) -> None:
    metrics = InMemoryMetrics()
    primary = FaultyLLM(planning_faults=["valid", fault])
    mock = FaultyLLM()
    run = await _agent([_candidate("mock", mock), _candidate("primary", primary)], metrics).run(
        _SAMPLE
    )
    assert run.report.status == "complete" and run.report.meta.from_fallback
    assert run.report.meta.demo_mode and "mock" in run.report.meta.model
    assert "generated by offline mock model" in run.report.limitations
    assert _tools(run) == ["parse_logs"]
    assert metrics.snapshot().provider_errors == {"primary": {code: 1}}


@pytest.mark.asyncio
async def test_programmer_error_surfaces_without_fallback() -> None:
    metrics = InMemoryMetrics()
    secondary = FaultyLLM()
    with pytest.raises(TypeError, match="fixture programmer error"):
        await _agent(
            [
                _candidate("primary", FaultyLLM(faults=["programmer"])),
                _candidate("secondary", secondary),
            ],
            metrics,
        ).run(_SAMPLE)
    assert metrics.snapshot().llm_fallbacks == 0
    assert secondary.final_calls == 0


@pytest.mark.asyncio
async def test_seeded_chaos_always_returns_schema_valid_report() -> None:
    rng = random.Random(4107)
    outcomes = []
    for sample in _SAMPLES.values():
        metrics = InMemoryMetrics()
        fault_pool = [
            "invalid_json",
            "missing",
            "mitre",
            "evidence",
            "429",
            "timeout",
            "503",
            "valid",
        ]
        primary = FaultyLLM(faults=rng.choices(fault_pool, k=3))
        backup = FaultyLLM(faults=rng.choices(fault_pool, k=3))
        run = await _agent(
            [_candidate("primary", primary), _candidate("backup", backup)], metrics
        ).run(sample)
        outcomes.append(TriageReport.model_validate_json(run.report.model_dump_json()).status)
        await _assert_valid(run)
    assert set(outcomes) <= {"complete", "partial", "failed"}


async def _assert_valid(run: TriageRun) -> None:
    validate_report(
        run.report,
        {step.step_id for step in run.trace.steps if step.type == "tool"},
        await fixture_index().allowed_technique_ids(),
    )


@pytest.mark.asyncio
async def test_breaker_skips_open_provider_and_closes_after_half_open_probe() -> None:
    now = 0.0
    metrics = InMemoryMetrics()
    primary = FaultyLLM(planning_faults=["429", "503"])
    agent = _agent(
        [_candidate("primary", primary), _candidate("secondary", FaultyLLM())],
        metrics,
        clock=lambda: now,
        llm_breaker_failure_threshold=2,
        llm_breaker_cooldown_s=5,
    )
    for _ in range(2):
        run = await agent.run(_SAMPLE, no_cache=True)
        assert run.report.meta.model == "secondary:test"
    assert metrics.snapshot().circuit_opens == 1
    run = await agent.run(_SAMPLE, no_cache=True)
    assert any(step.name == "circuit_skip" for step in run.trace.steps)
    assert run.report.meta.model == "secondary:test" and primary.final_calls == 0
    now = 5
    probe = await agent.run(_SAMPLE, no_cache=True)
    assert probe.report.meta.model == "primary:test" and not probe.report.meta.from_fallback
    now = 5.1
    recovered = await agent.run(_SAMPLE, no_cache=True)
    assert recovered.report.meta.model == "primary:test" and primary.final_calls == 2
    counts = metrics.snapshot()
    assert counts.circuit_opens == 1 and counts.llm_fallbacks == 3
    assert counts.provider_errors == {"primary": {"http_429": 1, "http_503": 1}}


@pytest.mark.asyncio
async def test_shared_token_budget_includes_the_primary_before_fallback() -> None:
    baseline = await _agent([_candidate("primary", FaultyLLM())], InMemoryMetrics()).run(_SAMPLE)
    metrics = InMemoryMetrics()
    run = await _agent(
        [_candidate("primary", FaultyLLM(faults=["missing"])), _candidate("backup", FaultyLLM())],
        metrics,
        llm_repair_attempts=0,
        agent_token_budget=baseline.report.meta.total_tokens + 1,
    ).run(_SAMPLE)
    assert run.report.status == "partial" and run.report.meta.from_fallback
    assert any("token budget" in item for item in run.report.limitations)
    assert _tools(run) == _tools(baseline)
    assert metrics.snapshot().partial_runs == metrics.snapshot().llm_fallbacks == 1


@pytest.mark.asyncio
async def test_shared_wall_clock_includes_the_primary_before_fallback() -> None:
    now = 0.0

    def advance() -> None:
        nonlocal now
        now = 31

    metrics = InMemoryMetrics()
    run = await _agent(
        [
            _candidate("primary", FaultyLLM(faults=["429"])),
            _candidate("backup", FaultyLLM(faults=["elapse"], advance_clock=advance)),
        ],
        metrics,
        clock=lambda: now,
        agent_time_budget_s=25,
    ).run(_SAMPLE)
    assert run.report.status == "partial" and run.report.meta.from_fallback
    assert any("time budget" in note for note in run.report.limitations)
    assert metrics.snapshot().partial_runs == metrics.snapshot().llm_fallbacks == 1


@pytest.mark.asyncio
async def test_fatal_client_error_has_no_fallback() -> None:
    metrics = InMemoryMetrics()
    secondary = FaultyLLM()
    run = await _agent(
        [_candidate("primary", FaultyLLM(faults=["400"])), _candidate("backup", secondary)],
        metrics,
    ).run(_SAMPLE)
    assert run.report.status == "failed" and not run.report.meta.from_fallback
    assert metrics.snapshot().provider_errors == {"primary": {"http_400": 1}}
    assert metrics.snapshot().llm_fallbacks == 0 and secondary.final_calls == 0


@pytest.mark.asyncio
async def test_cli_json_can_include_metrics(capsys: pytest.CaptureFixture[str]) -> None:
    run = await _agent([_candidate("mock", FaultyLLM())], InMemoryMetrics()).run(_SAMPLE)
    print_run(run, as_json=True, metrics=True)
    payload = json.loads(capsys.readouterr().out)
    assert payload["report"]["status"] == "complete"
    assert "repairs_succeeded" in payload["metrics"]


def test_sdk_failure_classes_and_unknown_logging(caplog: pytest.LogCaptureFixture) -> None:
    request = httpx.Request("POST", "https://provider.example.test")
    auth = anthropic.AuthenticationError(
        "fixture credential",
        response=httpx.Response(401, request=request),
        body=None,
    )
    rate_limit = openai.RateLimitError(
        "fixture credential",
        response=httpx.Response(429, request=request),
        body=None,
    )
    assert classify_failure(auth).kind == FailureKind.FALLBACK
    assert classify_failure(rate_limit).code == "http_429"
    assert classify_failure(rate_limit).kind == FailureKind.RETRYABLE
    assert classify_failure(RuntimeError("fixture credential")).code == "provider_error"
    assert any(record.levelname == "ERROR" for record in caplog.records)
    assert "fixture credential" not in caplog.text


def test_failure_preview_redacts_configured_values_and_unclosed_credentials() -> None:
    configured = "fixture-known-secret"
    raw = "unkeyed " + configured + ' and {"password":"unfinished secret phrase'
    failure = invalid_report({"raw": raw}, ["invalid JSON"], [configured])
    assert failure.raw_output is not None
    assert configured not in failure.raw_output
    assert "unfinished secret phrase" not in failure.raw_output
    assert failure.raw_output.count("[REDACTED]") == 2


@pytest.mark.asyncio
async def test_stored_trace_and_structured_logs_redact_nested_secrets() -> None:
    store = MemoryTraceStore()
    config = Settings(database_url=None, llm_providers="mock")
    agents = [
        _candidate("primary", FaultyLLM(faults=["secrets"])),
        _candidate("mock", FaultyLLM(faults=["secret_output"])),
    ]

    async def tool(name: str, args: dict[str, Any], callback: TraceCallbackHandler) -> str:
        return json.dumps(
            {
                "ok": False,
                "error": f"provider_access_denied: {_TRACE_TOOL_SECRET}",
                "data": None,
            }
        )

    text = io.StringIO()
    handler = logging.StreamHandler(text)
    logger.addHandler(handler)
    try:
        alert = _SAMPLE.model_copy(update={"raw_text": f"Untrusted log {_TRACE_ALERT_SECRET}"})
        run = await AgentOrchestrator(
            config,
            candidates=agents,
            store=store,
            invoke_tool=tool,
        ).run(alert)
    finally:
        logger.removeHandler(handler)

    stored = await store.get(run.trace.trace_id)
    assert stored is not None and stored.report.status == "complete"
    snapshot = stored.model_dump_json() + text.getvalue()
    assert "postgresql://***" in snapshot and "[REDACTED]" in snapshot
    for secret in (
        _TRACE_ALERT_SECRET,
        _TRACE_TOOL_SECRET,
        _TRACE_MODEL_SECRET,
        _TRACE_DB_PASSWORD,
        "trace-fixture-credential",
    ):
        assert secret not in snapshot


@pytest.mark.asyncio
async def test_failed_and_partial_runs_are_stored() -> None:
    store = MemoryTraceStore()
    for expected in ("failed", "partial"):
        settings = Settings(
            database_url=None,
            llm_providers="mock",
            agent_max_steps=1 if expected == "partial" else 8,
        )
        run = await AgentOrchestrator(
            settings,
            candidates=[_candidate("mock", FaultyLLM(faults=["400"]))],
            store=store,
        ).run(_SAMPLE)
        saved = await store.get(run.trace.trace_id)
        assert saved is not None
        assert saved.report.status == expected
        assert saved.steps == run.trace.steps
