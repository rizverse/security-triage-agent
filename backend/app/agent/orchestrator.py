"""Bound one triage run and validate the final report against tool evidence."""

import asyncio
import hashlib
import json
import time
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from langchain_core.language_models import LanguageModelInput
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.messages.tool import ToolCall
from langchain_core.runnables import Runnable
from langsmith import tracing_context
from pydantic import ValidationError

from app.agent.evidence import SCHEMAS, Envelope, Evidence, Outcome, canonical_target
from app.agent.prompts import PROMPT_VERSION, SanitizedAlert, sanitize_alert, system_prompt
from app.agent.recorder import Recorder, RunTrace, Step, StepRecorder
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
    TriageReport,
)
from app.domain.validators import validate_report
from app.llm.factory import Candidate, build_candidates
from app.tools.context import effective_tool_settings, tool_settings
from app.tools.log_parser import parse_logs
from app.tools.mitre import allowed_technique_ids, retrieve_mitre_techniques
from app.tools.mitre.models import RetrievalInput
from app.tools.reputation import lookup_ip_reputation, lookup_url_reputation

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


class TriageRun(DomainModel):
    """The validated report and corresponding in-memory trace."""

    report: TriageReport
    trace: RunTrace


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
        clock: Callable[[], float] = time.monotonic,
        recorder_factory: Callable[[], Recorder] = StepRecorder,
    ) -> None:
        self._settings = settings
        self._candidates = tuple(candidates or build_candidates(settings))
        self._clock = clock
        self._recorder_factory = recorder_factory

    async def run(self, alert: Alert) -> TriageRun:
        """Run the first available candidate and return a report even on budget exhaustion."""
        state = _Run(
            alert, self._settings, self._candidates[0], self._clock, self._recorder_factory()
        )
        with tracing_context(enabled=False), tool_settings(state.tool_config):
            try:
                report = await state.converse(sanitize_alert(alert.raw_text))
            except _BudgetStop as stop:
                report = state.recovery_report(ReportStatus.PARTIAL, str(stop))
            except _RunFailure as failure:
                report = state.recovery_report(ReportStatus.FAILED, str(failure))
            except Exception:
                report = state.recovery_report(ReportStatus.FAILED, "The triage run failed.")
        return TriageRun(
            report=report,
            trace=RunTrace(
                trace_id=state.trace_id,
                prompt_version=PROMPT_VERSION,
                instruction_flags=state.instruction_flags,
                steps=state.recorder.snapshot(),
            ),
        )


class _Run:
    def __init__(
        self,
        alert: Alert,
        settings: Settings,
        candidate: Candidate,
        clock: Callable[[], float],
        recorder: Recorder,
    ) -> None:
        self.alert = alert
        self.settings = settings
        self.candidate = candidate
        self.clock = clock
        self.recorder = recorder
        self.tool_config = effective_tool_settings(settings, demo=candidate.demo)
        self.started = clock()
        self.trace_id = uuid4()
        self.alert_id = (
            alert.id or hashlib.sha256(alert.model_dump_json().encode("utf-8")).hexdigest()[:24]
        )
        self.instruction_flags: tuple[str, ...] = ()
        self.evidence = Evidence()
        self.memo: dict[tuple[str, str], Outcome] = {}
        self.model_steps = 0
        self.tool_calls = 0
        self.tokens = 0
        self.cost = 0.0

    def _remaining(self) -> float:
        return self.settings.agent_time_budget_s - (self.clock() - self.started)

    def _check_budget(self) -> None:
        if self._remaining() <= 0:
            raise _BudgetStop("Wall-clock time budget exhausted.")
        if self.tokens >= self.settings.agent_token_budget:
            raise _BudgetStop("LLM token budget exhausted.")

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
            model=self.candidate.label,
            cache=CacheStatus.BYPASS,
            total_tokens=self.tokens,
            cost_usd=self.cost,
            duration_ms=max(0, (self.clock() - self.started) * 1000),
            prompt_version=PROMPT_VERSION,
            demo_mode=self.candidate.demo,
        )

    def _notes(self) -> list[str]:
        notes = self.evidence.limitations()
        if self.instruction_flags:
            notes.append("Instruction-like alert content was treated as data.")
        if not self.candidate.demo and self.candidate.label not in self.settings.llm_price_table:
            notes.append("No price is configured for the selected model. Cost was not estimated.")
        return notes

    def recovery_report(self, status: ReportStatus, reason: str) -> TriageReport:
        """Preserve corroborated observations when synthesis cannot finish."""
        partial = status == ReportStatus.PARTIAL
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
            limitations=[reason, *self._notes()],
            meta=self._meta(),
        )

    async def converse(self, alert_input: SanitizedAlert) -> TriageReport:
        """Plan, execute tools, and request one structured final report."""
        self.instruction_flags = alert_input.flags
        chat = self.candidate.model
        planner = chat.bind_tools(list(_TOOLS.values()))
        messages: list[BaseMessage] = [
            SystemMessage(content=system_prompt()),
            HumanMessage(content=alert_input.text),
        ]
        while True:
            response = await self._model_step(planner, "plan", messages)
            if not isinstance(response, AIMessage) or response.invalid_tool_calls:
                raise _RunFailure("The model returned an invalid tool-call response.")
            if not response.tool_calls:
                break
            messages.append(response)
            messages.extend(await self._tool_batch(response.tool_calls))

        synthesize = chat.with_structured_output(TriageReport, include_raw=True)
        final = await self._model_step(
            synthesize, "synthesize", [*messages, HumanMessage(content=_FINAL_REQUEST)]
        )
        return await self._validate_final(final)

    async def _model_step(
        self,
        runnable: Runnable[LanguageModelInput, Any],
        name: str,
        messages: list[BaseMessage],
    ) -> Any:
        self._check_budget()
        if self.model_steps >= self.settings.agent_max_steps:
            raise _BudgetStop("LLM step budget exhausted.")
        self.model_steps += 1
        started, tick = datetime.now(UTC), self.clock()
        incoming = outgoing = 0
        step_cost = 0.0
        status, error = TraceStepStatus.SUCCESS, None
        replied = False
        try:
            result = await self._within_time(lambda: runnable.ainvoke(messages))
            replied = True
            raw = result.get("raw") if isinstance(result, dict) else result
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
        except Exception as exc:
            status, error = TraceStepStatus.ERROR, "model_error"
            detail = _validation_details(exc)
            if name == "synthesize" and detail:
                raise _RunFailure(f"Report validation failed ({detail}).") from None
            raise _RunFailure("The selected model call failed.") from None
        finally:
            self.recorder.record(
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
                )
            )

    async def _validate_final(self, final: object) -> TriageReport:
        if not isinstance(final, dict) or final.get("parsing_error") is not None:
            details = _validation_details(
                final.get("parsing_error") if isinstance(final, dict) else None
            )
            raise _RunFailure(
                f"Report validation failed ({details or 'structured output was invalid'})."
            )
        try:
            report = TriageReport.model_validate(final.get("parsed"))
            ids = (
                await self._within_time(lambda: allowed_technique_ids(self.tool_config))
                if report.mitre
                else set()
            )
            validate_report(
                report, {item.step_id for item in self.evidence.outcomes if item.result.ok}, ids
            )
            self.evidence.validate_citations(report)
        except ValidationError as error:
            raise _RunFailure(f"Report validation failed ({_validation_details(error)}).") from None
        except ValueError as error:
            raise _RunFailure(f"Report validation failed ({error}).") from None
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
                    outputs={"reused_step_id": previous.step_id},
                )
            )
            return previous
        if self.tool_calls >= self.settings.agent_max_tool_calls:
            raise _BudgetStop("Agent tool-call budget exhausted.")
        self.tool_calls += 1
        try:
            response = await self._within_time(lambda: _TOOLS[name].ainvoke(args))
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
            )
        )
        outcome = Outcome(name, step_id, result, target)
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


def _validation_details(error: object) -> str | None:
    cause = error.__cause__ if isinstance(error, BaseException) else None
    validation = error if isinstance(error, ValidationError) else cause
    if not isinstance(validation, ValidationError):
        return None
    details = []
    for item in validation.errors(include_input=False, include_context=False, include_url=False)[
        :8
    ]:
        field = item["loc"][0] if item["loc"] else None
        safe_field = field if field in TriageReport.model_fields else "report"
        details.append(f"{safe_field} {item['type']}")
    return ", ".join(details)
