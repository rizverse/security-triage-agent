"""Minimal replaceable recorder for in-memory step metadata."""

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol
from uuid import UUID

from pydantic import JsonValue

from app.domain.enums import CacheStatus, TraceStepStatus, TraceStepType
from app.domain.schemas import DomainModel, TraceStep


@dataclass(frozen=True, slots=True)
class Step:
    """Metadata for a completed, rejected, or interrupted step."""

    kind: TraceStepType
    name: str
    started_at: datetime
    duration_ms: float
    status: TraceStepStatus
    error: str | None = None
    inputs: JsonValue = None
    outputs: JsonValue = None
    tokens_in: int | None = None
    tokens_out: int | None = None
    cost_usd: float | None = None
    model: str | None = None
    provider: str | None = None
    fallback_reason: str | None = None
    parent_id: str | None = None
    cache: CacheStatus | None = None


class Recorder(Protocol):
    """Trace sink used by the orchestrator."""

    def record(self, step: Step) -> str:
        """Save the step and assign its evidence ID."""
        ...

    def snapshot(self) -> list[TraceStep]:
        """Read a snapshot of recorded steps."""
        ...


class StepRecorder:
    """Assign sequential IDs and retain a run's step metadata in memory."""

    def __init__(self) -> None:
        self._steps: list[TraceStep] = []

    def record(self, step: Step) -> str:
        """Store safe metadata and return the generated step ID."""
        step_id = f"s{len(self._steps) + 1}"
        self._steps.append(
            TraceStep(
                step_id=step_id,
                parent_id=step.parent_id,
                type=step.kind,
                name=step.name,
                started_at=step.started_at,
                duration_ms=step.duration_ms,
                status=step.status,
                error=step.error,
                inputs=step.inputs,
                outputs=step.outputs,
                tokens_in=step.tokens_in,
                tokens_out=step.tokens_out,
                cost_usd=step.cost_usd,
                model=step.model,
                provider=step.provider,
                fallback_reason=step.fallback_reason,
                cache=step.cache,
            )
        )
        return step_id

    def snapshot(self) -> list[TraceStep]:
        """Return the current steps in recorded order."""
        return list(self._steps)


class RunTrace(DomainModel):
    """Run metadata and the redacted trace in recording order."""

    trace_id: UUID
    prompt_version: str
    instruction_flags: tuple[str, ...]
    steps: list[TraceStep]
