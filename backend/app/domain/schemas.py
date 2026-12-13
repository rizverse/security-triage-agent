"""Pydantic contracts for alerts, triage reports, tools, and traces."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator

from app.domain.enums import (
    AlertSource,
    CacheStatus,
    IOCType,
    LogFormat,
    ReportStatus,
    Reputation,
    Severity,
    TraceStepStatus,
    TraceStepType,
    Verdict,
)

ALERT_MAX_BYTES = 20 * 1024
NonNegativeInt = Annotated[int, Field(ge=0)]
NonNegativeFloat = Annotated[float, Field(ge=0, allow_inf_nan=False)]


class DomainModel(BaseModel):
    """Reject unknown fields in domain contracts."""

    model_config = ConfigDict(extra="forbid")


class Alert(DomainModel):
    """Raw alert submitted for triage."""

    id: str | None = None
    source: AlertSource
    timestamp: datetime | None = None
    raw_text: str = Field(
        min_length=1,
        max_length=ALERT_MAX_BYTES,
        description="Non-blank UTF-8 alert text, up to 20,480 bytes.",
        json_schema_extra={"x-maxUtf8Bytes": ALERT_MAX_BYTES},
    )
    format_hint: LogFormat | None = None

    @field_validator("raw_text")
    @classmethod
    def validate_text(cls, value: str) -> str:
        """Check UTF-8 size and reject whitespace-only alerts."""
        if not value.strip():
            raise ValueError("Alert text must not be blank")
        try:
            size = len(value.encode("utf-8"))
        except UnicodeEncodeError as error:
            raise ValueError("Alert text must be valid UTF-8") from error
        if size > ALERT_MAX_BYTES:
            raise ValueError(f"Alert text must not exceed {ALERT_MAX_BYTES} UTF-8 bytes")
        return value


class IOC(DomainModel):
    """Indicator cited from a trace step."""

    type: IOCType
    value: str
    reputation: Reputation
    evidence_ref: str = Field(min_length=1)


class MitreMapping(DomainModel):
    """ATT&CK technique and the evidence for its mapping."""

    technique_id: str = Field(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")
    name: str
    tactic: str
    rationale: str
    evidence_ref: str = Field(min_length=1)


class TimelineEvent(DomainModel):
    """Event with a timestamp when one can be established."""

    ts: datetime | None
    event: str


class RecommendedAction(DomainModel):
    """Advisory action with a positive priority."""

    priority: int = Field(ge=1)
    action: str
    rationale: str


class ReportMeta(DomainModel):
    """Run metadata included with a report."""

    trace_id: UUID
    model: str
    cache: CacheStatus
    total_tokens: NonNegativeInt
    cost_usd: NonNegativeFloat
    duration_ms: NonNegativeFloat
    prompt_version: str | None = None
    demo_mode: bool = False
    from_fallback: bool = False
    cached_from: UUID | None = None


class TriageReport(DomainModel):
    """Version 1.0 of the structured triage result."""

    schema_version: Literal["1.0"]
    alert_id: str
    status: ReportStatus
    verdict: Verdict
    severity: Severity
    confidence: float = Field(ge=0, le=1, allow_inf_nan=False)
    summary: str = Field(max_length=600)
    root_cause_hypothesis: str
    iocs: list[IOC]
    mitre: list[MitreMapping]
    timeline: list[TimelineEvent]
    recommended_actions: list[RecommendedAction]
    limitations: list[str]
    meta: ReportMeta


class ToolResult[DataT](DomainModel):
    """Uniform envelope for a successful tool result or a returned error."""

    ok: bool
    data: DataT | None = None
    error: str | None = None
    provider: str | None = None
    latency_ms: NonNegativeFloat = 0
    cached: bool = False
    from_fallback: bool = False


class TraceStep(DomainModel):
    """Recorded operation and its caller-provided, redacted input and output."""

    step_id: str = Field(min_length=1)
    parent_id: str | None = None
    type: TraceStepType
    name: str
    inputs: JsonValue = None
    outputs: JsonValue = None
    started_at: datetime
    duration_ms: NonNegativeFloat
    status: TraceStepStatus
    error: str | None = None
    tokens_in: NonNegativeInt | None = None
    tokens_out: NonNegativeInt | None = None
    cost_usd: NonNegativeFloat | None = None
    model: str | None = None
    provider: str | None = None
    cache: CacheStatus | None = None
    fallback_reason: str | None = None
