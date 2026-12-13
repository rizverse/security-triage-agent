"""Bound one triage run and validate the final report against tool evidence."""

import asyncio
import hashlib
import json
import logging
import time
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from langchain_core.exceptions import OutputParserException
from langchain_core.language_models import LanguageModelInput
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.messages.tool import ToolCall
from langchain_core.runnables import Runnable
from langsmith import tracing_context
from langsmith.utils import tracing_is_enabled
from pydantic import Field, JsonValue, SecretStr, ValidationError

from app.agent.evidence import SCHEMAS, Envelope, Evidence, Outcome, canonical_target
from app.agent.prompts import PROMPT_VERSION, SanitizedAlert, sanitize_alert, system_prompt
from app.agent.recorder import Recorder, RunTrace, Step
from app.agent.repair import InvalidReport, RepairLoop, invalid_report, parse_report
from app.cache.normalize import normalize_alert
from app.cache.service import Probe, ReportCache, build_cache, cache_version
from app.cache.store import CacheStore
from app.cache.tools import ToolCache, tool_cache_context
from app.config import Settings
from app.domain.enums import (
    CacheStatus,
    ReportStatus,
    Severity,
    TraceStepStatus,
    TraceStepType,
    Verdict,
)
from app.domain.schemas import (
    Alert,
    DomainModel,
    ReportMeta,
    ToolResult,
    TraceStep,
    TriageReport,
)
from app.domain.validators import validate_report
from app.llm.factory import Candidate, build_candidates
from app.llm.failures import ModelFailure, classify_failure
from app.llm.fallback import FallbackRouter, RouterEvent, RoutingFailure
from app.llm.metrics import MetricsRegistry, llm_metrics
from app.llm.mock_llm import MockLLM
from app.observability.logging import correlate, emit
from app.observability.store import StoredTrace, TraceStore, build_trace_store
from app.observability.tracer import (
    TraceCallbackHandler,
    TraceRecorder,
    export_langsmith,
    model_output,
)
from app.tools.circuit_breaker import ProviderCircuitBreaker
from app.tools.context import effective_tool_settings, tool_settings
from app.tools.log_parser import parse_logs
from app.tools.mitre import allowed_technique_ids, retrieve_mitre_techniques
from app.tools.mitre.models import RetrievalInput
from app.tools.reputation import lookup_ip_reputation, lookup_url_reputation
from app.tools.reputation.models import ReputationResult

_TOOLS = {
    tool.name: tool
    for tool in (
        parse_logs,
        lookup_ip_reputation,
        lookup_url_reputation,
        retrieve_mitre_techniques,
    )
}
_ORDER = {name: index for index, name in enumerate(_TOOLS)}
_FINAL_REQUEST = "Produce the final structured TriageReport supported by the tool step IDs above."
_REPUTATION_TARGETS = {"lookup_ip_reputation": "ip", "lookup_url_reputation": "url"}
REPLAY_SETTINGS = {
    "agent_max_steps",
    "agent_max_tool_calls",
    "agent_time_budget_s",
    "agent_token_budget",
    "llm_repair_attempts",
    "llm_price_table",
    "trace_redact_emails",
}
type ToolInvoker = Callable[[str, dict[str, Any], TraceCallbackHandler], Awaitable[str]]


async def _invoke_tool(name: str, args: dict[str, Any], callback: TraceCallbackHandler) -> str:
    result = await _TOOLS[name].ainvoke(args, config={"callbacks": [callback]})
    if not isinstance(result, str):
        raise TypeError("Expected a JSON tool result")
    return result


class TriageRun(DomainModel):
    """The validated report and corresponding in-memory trace."""

    report: TriageReport
    trace: RunTrace
    validation_errors: list[str] = Field(default_factory=list)
    raw_last_output: str | None = None


class _BudgetStop(Exception):
    pass


class _RunFailure(Exception):
    pass


class AgentOrchestrator:
    """Run the same tool-calling conversation for any configured chat model."""

    def __init__(
        self,
        settings: Settings,
        *,
        candidates: Sequence[Candidate] | None = None,
        clock: Callable[[], float] = time.perf_counter,
        recorder_factory: Callable[[], Recorder] | None = None,
        metrics: MetricsRegistry = llm_metrics,
        store: TraceStore | None = None,
        cache_store: CacheStore | None = None,
        invoke_tool: ToolInvoker = _invoke_tool,
        technique_ids: set[str] | None = None,
        allow_trace_export: bool = True,
    ) -> None:
        self._settings = settings
        self._metrics = metrics
        breaker = ProviderCircuitBreaker(
            failure_threshold=settings.llm_breaker_failure_threshold,
            cooldown_s=settings.llm_breaker_cooldown_s,
            clock=clock,
        )
        models = candidates or build_candidates(settings)
        self._router = FallbackRouter(models, breaker, metrics)
        self._cache = ReportCache(
            cache_store if cache_store is not None else build_cache(settings),
            settings,
            cache_version(settings, models, PROMPT_VERSION),
            metrics,
        )
        self._clock = clock
        self._recorder_factory = recorder_factory
        self.store = store if store is not None else build_trace_store(settings)
        self._invoke_tool = invoke_tool
        self._technique_ids = technique_ids
        self._allow_trace_export = allow_trace_export

    async def run(
        self,
        alert: Alert,
        *,
        no_cache: bool = False,
        record_cache_step: bool = True,
        on_step: Callable[[TraceStep], None] | None = None,
    ) -> TriageRun:
        """Try eligible models while preserving the run's evidence and budgets."""
        trace_id = uuid4()
        trace_recorder = TraceRecorder(
            trace_id,
            self._settings,
            self._metrics,
            recorder=self._recorder_factory() if self._recorder_factory else None,
            on_step=on_step,
        )
        state = _Run(
            alert,
            self._settings,
            self._router.first,
            self._clock,
            trace_recorder,
            self._metrics,
            trace_id,
            self._invoke_tool,
            self._technique_ids,
        )

        async def invoke(candidate: Candidate) -> TriageReport:
            return await state.converse(candidate, sanitized)

        probe = None
        with correlate(trace_id):
            try:
                sanitized = state.sanitize()
                bypass = no_cache or bool(sanitized.flags)
                probe = (
                    None
                    if bypass
                    else await self._cache.lookup(
                        normalize_alert(alert),
                        trace_recorder.redactor,
                    )
                )
                hit = probe.match if probe is not None else None
                if record_cache_step:
                    self._record_cache(state, probe)
                if hit is not None:
                    original = hit.report.meta
                    report = hit.report.model_copy(
                        update={
                            "alert_id": state.alert_id,
                            "meta": original.model_copy(
                                update={
                                    "trace_id": trace_id,
                                    "cached_from": original.trace_id,
                                    "cache": CacheStatus.HIT,
                                    "total_tokens": 0,
                                    "cost_usd": 0,
                                    "duration_ms": max(0, (state.clock() - state.started) * 1000),
                                }
                            ),
                        }
                    )
                else:
                    state.cache_status = CacheStatus.BYPASS if bypass else CacheStatus.MISS
                    tool_cache = (
                        ToolCache(
                            self._cache.store,
                            self._cache.version,
                            self._settings,
                            self._metrics,
                            trace_recorder.redactor,
                        )
                        if probe is not None
                        else None
                    )
                    with tracing_context(enabled=False), tool_cache_context(tool_cache):
                        report = await self._router.run(
                            invoke, state.record_router, state.check_model_budget
                        )
            except _BudgetStop as stop:
                self._metrics.increment("partial_runs")
                report = state.recovery_report(ReportStatus.PARTIAL, str(stop))
            except (_RunFailure, RoutingFailure) as failure:
                self._metrics.increment("failed_runs")
                report = state.recovery_report(ReportStatus.FAILED, str(failure))
            except asyncio.CancelledError:
                self._metrics.increment("partial_runs")
                report = state.recovery_report(ReportStatus.PARTIAL, "Triage was cancelled.")
                await self._finish(state, report, trace_recorder)
                raise
            except Exception:
                self._metrics.increment("failed_runs")
                report = state.recovery_report(ReportStatus.FAILED, "Unexpected triage error.")
                await self._finish(state, report, trace_recorder)
                raise
            result = await self._finish(state, report, trace_recorder)
            if probe is not None and probe.match is None and state.trace_saved:
                await self._cache.save(probe, result.report)
            return result

    def _record_cache(self, state: "_Run", probe: Probe | None) -> None:
        hit = probe.match if probe is not None else None
        if hit is not None:
            exact = hit.similarity is None
            outcome = "hit_exact" if exact else "hit_semantic"
            self._metrics.increment("cache_exact_hits" if exact else "cache_semantic_hits")
            tokens, cost = hit.report.meta.total_tokens, hit.report.meta.cost_usd
            self._metrics.cache_savings(tokens, cost)
            status = CacheStatus.HIT
        elif probe is None:
            self._metrics.increment("cache_bypasses")
            outcome, status, tokens, cost = "bypass", CacheStatus.BYPASS, 0, 0.0
        else:
            self._metrics.increment("cache_misses")
            outcome, status, tokens, cost = "miss", CacheStatus.MISS, 0, 0.0

        state.recorder.record(
            Step(
                TraceStepType.CACHE,
                "report_cache",
                datetime.now(UTC),
                0,
                TraceStepStatus.SUCCESS,
                cache=status,
                outputs={
                    "outcome": outcome,
                    "similarity": hit.similarity if hit else None,
                    "tokens_saved": tokens,
                    "usd_saved": cost,
                    "cached_from": str(hit.report.meta.trace_id) if hit else None,
                },
            )
        )

    async def _finish(
        self, state: "_Run", report: TriageReport, tracer: TraceRecorder
    ) -> TriageRun:
        redactor = tracer.redactor
        report_json = redactor.json(report.model_dump(mode="json"))
        assert isinstance(report_json, dict) and isinstance(report_json["summary"], str)
        report_json["summary"] = report_json["summary"][:600]
        report = TriageReport.model_validate(report_json)
        steps = state.recorder.snapshot()
        stored = StoredTrace(
            trace_id=state.trace_id,
            created_at=state.created_at,
            alert_hash=state.alert_hash,
            input_redacted=redactor.json(
                {
                    "alert": state.alert.model_dump(mode="json"),
                    "settings": self._settings.model_dump(mode="json", include=REPLAY_SETTINGS),
                },
                self._settings.trace_max_input_chars,
            ),
            report=report,
            steps=steps,
        )
        try:
            await self.store.save(stored)
            state.trace_saved = True
        except Exception as error:
            self._metrics.increment("trace_persist_failures")
            emit(
                self._settings.log_level,
                "trace_persist_failed",
                level=logging.ERROR,
                error_type=type(error).__name__,
            )
        if self._allow_trace_export and tracing_is_enabled():
            export_langsmith(stored, self._settings.log_level)
        self._metrics.record_run(
            report.meta.duration_ms,
            report.meta.from_fallback,
            state.last_invalid is not None,
        )
        tracer.finish(report.status)
        emit(
            self._settings.log_level,
            "triage_run",
            status=report.status,
            verdict=report.verdict,
            model=report.meta.model,
            duration_ms=report.meta.duration_ms,
            total_tokens=report.meta.total_tokens,
            cost_usd=report.meta.cost_usd,
            step_count=len(steps),
        )
        invalid = state.last_invalid if report.status == ReportStatus.FAILED else None
        return TriageRun(
            report=report,
            trace=RunTrace(
                trace_id=state.trace_id,
                prompt_version=PROMPT_VERSION,
                instruction_flags=state.instruction_flags,
                steps=steps,
            ),
            validation_errors=[redactor.text(error) or "" for error in invalid.errors]
            if invalid
            else [],
            raw_last_output=redactor.text(invalid.raw_output) if invalid else None,
        )


class _Run:
    def __init__(
        self,
        alert: Alert,
        settings: Settings,
        candidate: Candidate,
        clock: Callable[[], float],
        recorder: Recorder,
        metrics: MetricsRegistry,
        trace_id: UUID,
        invoke_tool: ToolInvoker,
        technique_ids: set[str] | None,
    ) -> None:
        self.alert = alert
        self.settings = settings
        self.candidate = candidate
        self.clock = clock
        self.recorder = recorder
        self.metrics = metrics
        self.cache_status = CacheStatus.BYPASS
        self.trace_saved = False
        self.from_fallback = False
        self.last_invalid: InvalidReport | None = None
        self.mitre_config: Settings | None = None
        self.allowed_mitre_ids = technique_ids
        self.invoke_tool = invoke_tool
        self.secrets = settings.api_key_values + tuple(
            field.get_secret_value()
            for field in vars(settings).values()
            if isinstance(field, SecretStr)
        )
        self.tool_config = effective_tool_settings(settings, demo=candidate.demo)
        self.started = clock()
        self.created_at = datetime.now(UTC)
        self.trace_id = trace_id
        self.alert_hash = hashlib.sha256(alert.model_dump_json().encode("utf-8")).hexdigest()
        self.alert_id = alert.id or self.alert_hash[:24]
        self.last_llm_id: str | None = None
        self.llm_ids: dict[str, str] = {}
        self.instruction_flags: tuple[str, ...] = ()
        self.evidence = Evidence()
        self.memo: dict[tuple[str, str], Outcome] = {}
        self.model_steps = 0
        self.tool_calls = 0
        self.tokens = 0
        self.cost = 0.0

    def sanitize(self) -> SanitizedAlert:
        """Frame untrusted alert text and record the sanitizer result."""
        started, tick = datetime.now(UTC), time.perf_counter()
        sanitized = sanitize_alert(self.alert.raw_text)
        self.instruction_flags = sanitized.flags
        self.recorder.record(
            Step(
                TraceStepType.SANITIZER,
                "sanitize_alert",
                started,
                (time.perf_counter() - tick) * 1000,
                TraceStepStatus.SUCCESS,
                inputs={"raw_text": self.alert.raw_text},
                outputs={"text": sanitized.text, "instruction_flags": list(sanitized.flags)},
            )
        )
        return sanitized

    def _remaining(self) -> float:
        return self.settings.agent_time_budget_s - (self.clock() - self.started)

    def _check_budget(self) -> None:
        if self._remaining() <= 0:
            raise _BudgetStop("Wall-clock time budget exhausted.")
        if self.tokens >= self.settings.agent_token_budget:
            raise _BudgetStop("LLM token budget exhausted.")

    def check_model_budget(self) -> None:
        """Check cumulative limits before starting another model call."""
        self._check_budget()
        if self.model_steps >= self.settings.agent_max_steps:
            raise _BudgetStop("LLM step budget exhausted.")

    def record_router(self, event: RouterEvent) -> None:
        """Record provider skips and successful admissions to fallback candidates."""
        target = event.target
        if target is not None:
            self.from_fallback = True
        self.recorder.record(
            Step(
                TraceStepType.ROUTER,
                event.kind,
                datetime.now(UTC),
                0,
                TraceStepStatus.SUCCESS if target is not None else TraceStepStatus.SKIPPED,
                inputs={
                    "from_model": event.source.label,
                    "to_model": target.label if target else None,
                },
                fallback_reason=event.reason,
                provider=(target or event.source).provider,
                model=(target or event.source).label,
                parent_id=self.llm_ids.get(event.source.label),
            )
        )

    def note_invalid(self, failure: InvalidReport) -> None:
        """Retain safe feedback for a failed run."""
        self.last_invalid = failure

    async def _within_time[T](self, invoke: Callable[[], Awaitable[T]]) -> T:
        remaining = self._remaining()
        if remaining <= 0:
            raise _BudgetStop("Wall-clock time budget exhausted.")
        deadline = asyncio.timeout(remaining)
        try:
            async with deadline:
                return await invoke()
        except TimeoutError:
            if deadline.expired():
                raise _BudgetStop("Wall-clock time budget exhausted.") from None
            raise

    def _meta(self) -> ReportMeta:
        return ReportMeta(
            trace_id=self.trace_id,
            model=(
                f"mock:{self.candidate.label}"
                if self.candidate.demo and "mock" not in self.candidate.label
                else self.candidate.label
            ),
            cache=self.cache_status,
            total_tokens=self.tokens,
            cost_usd=self.cost,
            duration_ms=max(0, (self.clock() - self.started) * 1000),
            prompt_version=PROMPT_VERSION,
            demo_mode=self.candidate.demo,
            from_fallback=self.from_fallback,
        )

    def _notes(self) -> list[str]:
        notes = self.evidence.limitations()
        if self.candidate.demo:
            notes.append("generated by offline mock model")
        if self.instruction_flags:
            notes.append("Instruction-like alert content was treated as data.")
        if not self.candidate.demo and self.candidate.label not in self.settings.llm_price_table:
            notes.append("No price is configured for the selected model. Cost was not estimated.")
        return notes

    def recovery_report(self, status: ReportStatus, reason: str) -> TriageReport:
        """Preserve corroborated observations when synthesis cannot finish."""
        partial = status == ReportStatus.PARTIAL
        validation_errors = (
            list(self.last_invalid.errors) if not partial and self.last_invalid else []
        )
        return TriageReport(
            schema_version="1.0",
            alert_id=self.alert_id,
            status=status,
            verdict=Verdict.INCONCLUSIVE,
            severity=Severity.INFO,
            confidence=0,
            summary="Triage stopped before synthesis completed."
            if partial
            else "Triage could not produce a validated final report.",
            root_cause_hypothesis="Insufficient information to determine a cause.",
            iocs=self.evidence.best_iocs()[:30],
            mitre=[],
            timeline=self.evidence.timeline(),
            recommended_actions=[],
            limitations=[reason, *validation_errors, *self._notes()],
            meta=self._meta(),
        )

    async def converse(self, candidate: Candidate, alert_input: SanitizedAlert) -> TriageReport:
        """Gather evidence once, then synthesize with the current candidate."""
        self.candidate = candidate
        self.tool_config = effective_tool_settings(self.settings, demo=candidate.demo)
        chat = candidate.model
        base: list[BaseMessage] = [
            SystemMessage(content=system_prompt()),
            HumanMessage(content=alert_input.text),
        ]
        with tool_settings(self.tool_config):
            if not self.memo:
                await self._gather(chat.bind_tools(list(_TOOLS.values())), list(base))

            synthesize = chat.with_structured_output(TriageReport, include_raw=True)
            messages = [
                *base,
                self.evidence.synthesis_message(),
                HumanMessage(content=_FINAL_REQUEST),
            ]
            repair = RepairLoop(
                attempts=self.settings.llm_repair_attempts,
                recorder=self.recorder,
                metrics=self.metrics,
                clock=self.clock,
                check_budget=self.check_model_budget,
                note_invalid=self.note_invalid,
                parent_id=lambda: self.last_llm_id,
            )

            async def generate(name: str, conversation: list[BaseMessage]) -> object:
                return await self._model_step(synthesize, name, conversation)

            return await repair.run(
                messages,
                generate,
                self._validate_final,
                evidence_ids=sorted(
                    item.step_id for item in self.evidence.outcomes if item.result.ok
                ),
                model=candidate.label,
                provider=candidate.provider,
            )

    async def _gather(
        self,
        planner: Runnable[LanguageModelInput, Any],
        messages: list[BaseMessage],
    ) -> None:
        while True:
            response = await self._model_step(planner, "plan", messages)
            if not isinstance(response, AIMessage) or response.invalid_tool_calls:
                raise _RunFailure("The model returned an invalid tool-call response.")
            if not response.tool_calls:
                return
            messages.append(response)
            messages.extend(await self._tool_batch(response.tool_calls))

    async def _model_step(
        self,
        runnable: Runnable[LanguageModelInput, Any],
        name: str,
        messages: list[BaseMessage],
    ) -> Any:
        self.check_model_budget()
        model = self.candidate.model
        if self.candidate.demo and isinstance(model, MockLLM):
            if self.tokens + model.maximum_usage(len(messages)) > self.settings.agent_token_budget:
                raise _BudgetStop("Agent token budget exhausted.")
        self.model_steps += 1
        started, tick = datetime.now(UTC), self.clock()
        incoming = outgoing = 0
        step_cost = 0.0
        status, error = TraceStepStatus.SUCCESS, None
        replied = False
        callback = TraceCallbackHandler()
        outputs: JsonValue = None
        try:
            result = await self._within_time(
                lambda: runnable.ainvoke(messages, config={"callbacks": [callback]})
            )
            replied = True
            raw = result.get("raw") if isinstance(result, dict) else result
            if isinstance(raw, AIMessage):
                captured = callback.outputs
                outputs = captured if isinstance(captured, dict) else model_output(raw)
                if isinstance(result, dict) and isinstance(result.get("parsed"), TriageReport):
                    outputs["structured_report"] = result["parsed"].model_dump(mode="json")
            usage = raw.usage_metadata if isinstance(raw, AIMessage) else None
            if usage is None:
                status, error = TraceStepStatus.ERROR, "usage_unavailable"
                raise _BudgetStop(
                    "Token budget could not be checked because model usage was unavailable."
                )
            incoming, outgoing = usage["input_tokens"], usage["output_tokens"]
            self.tokens += max(incoming + outgoing, usage["total_tokens"])
            price = self.settings.llm_price_table.get(self.candidate.label)
            if price is not None and not self.candidate.demo:
                step_cost = (incoming * price.input + outgoing * price.output) / 1_000_000
                self.cost += step_cost
            if isinstance(result, dict) and result.get("parsing_error") is not None:
                status, error = TraceStepStatus.ERROR, "structured_output_invalid"
            self._check_budget()
            return result
        except _BudgetStop:
            if not replied:
                status, error = TraceStepStatus.TIMEOUT, "time_budget"
            raise
        except asyncio.CancelledError:
            status, error = TraceStepStatus.ERROR, "cancelled"
            raise
        except (OutputParserException, ValidationError) as exc:
            outputs = {"message": str(exc), "raw": getattr(exc, "llm_output", None)}
            if name == "plan":
                status, error = TraceStepStatus.ERROR, "programmer_error"
                raise
            status, error = TraceStepStatus.ERROR, "structured_output_invalid"
            return {"raw": getattr(exc, "llm_output", None), "parsing_error": exc}
        except Exception as exc:
            outputs = callback.outputs or {"message": str(exc)}
            failure = classify_failure(exc)
            status, error = TraceStepStatus.ERROR, failure.code
            if failure.programmer_error:
                raise
            raise ModelFailure(failure) from None
        finally:
            self.last_llm_id = self.recorder.record(
                Step(
                    TraceStepType.LLM,
                    name,
                    started,
                    max(0, (self.clock() - tick) * 1000),
                    status,
                    error=error,
                    tokens_in=incoming,
                    tokens_out=outgoing,
                    cost_usd=step_cost,
                    model=self.candidate.label,
                    provider=self.candidate.provider,
                    inputs=callback.inputs,
                    outputs=outputs if outputs is not None else callback.outputs,
                )
            )
            self.llm_ids[self.candidate.label] = self.last_llm_id

    async def _validate_final(self, final: object) -> TriageReport:
        started, tick = datetime.now(UTC), self.clock()
        status, code = TraceStepStatus.SUCCESS, None
        outputs: JsonValue = {"valid": True}
        try:
            return await self._validate_report(final)
        except InvalidReport as error:
            status, code = TraceStepStatus.ERROR, "invalid_report"
            outputs = {"errors": list(error.errors)}
            raise
        except (_BudgetStop, asyncio.CancelledError):
            status, code = TraceStepStatus.TIMEOUT, "validation_interrupted"
            outputs = None
            raise
        except Exception:
            status, code = TraceStepStatus.ERROR, "validation_error"
            outputs = None
            raise
        finally:
            self.recorder.record(
                Step(
                    TraceStepType.VALIDATION,
                    "validate",
                    started,
                    max(0, (self.clock() - tick) * 1000),
                    status,
                    error=code,
                    outputs=outputs,
                    parent_id=self.last_llm_id,
                    model=self.candidate.label,
                    provider=self.candidate.provider,
                )
            )

    async def _validate_report(self, final: object) -> TriageReport:
        report = parse_report(final, self.secrets)
        if report.mitre and self.allowed_mitre_ids is None:
            settings = self.mitre_config or self.tool_config
            self.allowed_mitre_ids = await self._within_time(
                lambda: allowed_technique_ids(settings)
            )
        try:
            validate_report(
                report,
                {item.step_id for item in self.evidence.outcomes if item.result.ok},
                self.allowed_mitre_ids or set(),
            )
            self.evidence.validate_citations(report)
        except ValueError as error:
            raise invalid_report(final, str(error).split(". "), self.secrets) from None
        self._check_budget()
        limitations = self.evidence.limitations()
        return report.model_copy(
            update={
                "alert_id": self.alert_id,
                "status": ReportStatus.COMPLETE,
                "confidence": min(report.confidence, 0.65) if limitations else report.confidence,
                "limitations": list(dict.fromkeys([*report.limitations, *self._notes()])),
                "meta": self._meta(),
            }
        )

    def _prepare(self, call: ToolCall) -> tuple[dict[str, Any], str | None]:
        name, args = call["name"], call["args"]
        if name == "parse_logs":
            return {"raw_text": self.alert.raw_text, "format_hint": self.alert.format_hint}, None
        if name in _REPUTATION_TARGETS:
            field = _REPUTATION_TARGETS[name]
            value = args.get(field)
            if not isinstance(value, str) or len(value) > 4096:
                raise ValueError("invalid_input")
            try:
                target = canonical_target(name, value)
            except ValueError:
                raise ValueError("invalid_input") from None
            if (name, target) not in self.evidence.lookup_targets():
                raise ValueError("ioc_not_in_parser_output")
            return {field: target}, target
        if name == "retrieve_mitre_techniques":
            if not any(
                item.name == "parse_logs" and item.result.ok for item in self.evidence.outcomes
            ):
                raise ValueError("parser_result_required")
            try:
                request = RetrievalInput.model_validate(args)
            except ValidationError:
                raise ValueError("invalid_input") from None
            return {"query": " ".join(request.query.split()), "top_k": request.top_k}, None
        raise ValueError("tool_not_allowed")

    async def _tool_batch(self, calls: list[ToolCall]) -> list[ToolMessage]:
        ids = [call["id"] for call in calls]
        if None in ids or len(ids) != len(set(ids)):
            raise _RunFailure("The model returned missing or duplicate tool-call IDs.")
        results: dict[str, ToolMessage] = {}
        for call in sorted(calls, key=_tool_order):
            call_id = call["id"]
            assert call_id is not None
            results[call_id] = (await self._execute(call)).tool_message(call_id)
        return [results[call_id] for call_id in ids if call_id is not None]

    async def _execute(self, call: ToolCall) -> Outcome:
        self._check_budget()
        started, tick = datetime.now(UTC), self.clock()
        name = call["name"] if call["name"] in _TOOLS else "unknown_tool"
        target = None
        try:
            args, target = self._prepare(call)
        except ValueError as error:
            result: Envelope = ToolResult[None](ok=False, error=str(error))
            step_id = self.recorder.record(
                Step(
                    TraceStepType.TOOL,
                    name,
                    started,
                    0,
                    TraceStepStatus.SKIPPED,
                    error=result.error,
                    inputs=call["args"],
                    parent_id=self.last_llm_id,
                )
            )
            outcome = Outcome(name, step_id, result)
            self.evidence.outcomes.append(outcome)
            return outcome

        key = name, json.dumps(args, sort_keys=True, separators=(",", ":"))
        if key in self.memo:
            previous = self.memo[key]
            self.recorder.record(
                Step(
                    TraceStepType.TOOL,
                    name,
                    started,
                    0,
                    TraceStepStatus.SKIPPED,
                    error="duplicate_tool_call",
                    inputs=args,
                    outputs={"reused_step_id": previous.step_id},
                    parent_id=self.last_llm_id,
                )
            )
            return previous
        if self.tool_calls >= self.settings.agent_max_tool_calls:
            raise _BudgetStop("Agent tool-call budget exhausted.")
        self.tool_calls += 1
        callback = TraceCallbackHandler()
        try:
            response = await self._within_time(lambda: self.invoke_tool(name, args, callback))
            result = SCHEMAS[name].model_validate_json(response)
        except _BudgetStop:
            self.recorder.record(
                Step(
                    TraceStepType.TOOL,
                    name,
                    started,
                    max(0, (self.clock() - tick) * 1000),
                    TraceStepStatus.TIMEOUT,
                    error="time_budget",
                    inputs=callback.inputs or args,
                    outputs=callback.outputs,
                    parent_id=self.last_llm_id,
                )
            )
            raise
        except asyncio.CancelledError:
            self.recorder.record(
                Step(
                    TraceStepType.TOOL,
                    name,
                    started,
                    max(0, (self.clock() - tick) * 1000),
                    TraceStepStatus.ERROR,
                    error="cancelled",
                    inputs=callback.inputs or args,
                    parent_id=self.last_llm_id,
                )
            )
            raise
        except Exception:
            result = ToolResult[None](ok=False, error="tool_error")

        step_id = self.recorder.record(
            Step(
                TraceStepType.TOOL,
                name,
                started,
                max(0, (self.clock() - tick) * 1000),
                TraceStepStatus.SUCCESS if result.ok else TraceStepStatus.ERROR,
                error=result.error,
                provider=result.provider,
                inputs=callback.inputs or args,
                outputs=result.model_dump(mode="json"),
                parent_id=self.last_llm_id,
                cache=CacheStatus.HIT if result.cached else CacheStatus.BYPASS,
                fallback_reason=result.data.fallback_reason
                if isinstance(result.data, ReputationResult)
                else None,
            )
        )
        if result.cached:
            self.recorder.record(
                Step(
                    TraceStepType.CACHE,
                    "tool_cache",
                    datetime.now(UTC),
                    0,
                    TraceStepStatus.SUCCESS,
                    parent_id=step_id,
                    cache=CacheStatus.HIT,
                    outputs={"tool": name, "outcome": "hit"},
                )
            )
        outcome = Outcome(name, step_id, result, target)
        if name == "retrieve_mitre_techniques" and result.ok:
            self.mitre_config = self.tool_config
        self.memo[key] = outcome
        self.evidence.outcomes.append(outcome)
        self._check_budget()
        return outcome


def _tool_order(call: ToolCall) -> tuple[int, str]:
    name = call["name"]
    field = _REPUTATION_TARGETS.get(name)
    value = call["args"].get(field) if field else None
    if not isinstance(value, str) or len(value) > 4096:
        return _ORDER.get(name, len(_TOOLS)), ""
    try:
        return _ORDER[name], canonical_target(name, value)
    except ValueError:
        return _ORDER[name], ""
