"""PostgreSQL models for triage reports and their trace steps."""

from datetime import datetime
from uuid import UUID

from pydantic import JsonValue
from sqlalchemy import DateTime, ForeignKey, ForeignKeyConstraint, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Metadata shared by Phase 5 trace tables."""


class TriageRunRow(Base):
    """One completed, partial, or failed triage run."""

    __tablename__ = "triage_runs"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    alert_hash: Mapped[str] = mapped_column(Text, index=True)
    input_redacted: Mapped[JsonValue] = mapped_column(JSONB, nullable=False)
    report_json: Mapped[JsonValue] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(Text)
    verdict: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(Text)
    cache_status: Mapped[str] = mapped_column(Text)
    model: Mapped[str] = mapped_column(Text)
    tokens_in: Mapped[int]
    tokens_out: Mapped[int]
    cost_usd: Mapped[float]
    duration_ms: Mapped[float]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class TraceStepRow(Base):
    """A step scoped to one trace, with an optional parent in the same trace."""

    __tablename__ = "trace_steps"
    __table_args__ = (
        ForeignKeyConstraint(
            ("trace_id", "parent_id"),
            ("trace_steps.trace_id", "trace_steps.id"),
            deferrable=True,
            initially="DEFERRED",
        ),
    )

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    trace_id: Mapped[UUID] = mapped_column(
        ForeignKey("triage_runs.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    parent_id: Mapped[str | None] = mapped_column(Text)
    type: Mapped[str] = mapped_column(Text)
    name: Mapped[str] = mapped_column(Text)
    input_json: Mapped[JsonValue] = mapped_column(JSONB, nullable=False)
    output_json: Mapped[JsonValue] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(Text)
    error: Mapped[str | None] = mapped_column(Text)
    provider: Mapped[str | None] = mapped_column(Text)
    model: Mapped[str | None] = mapped_column(Text)
    tokens_in: Mapped[int | None]
    tokens_out: Mapped[int | None]
    cost_usd: Mapped[float | None]
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    duration_ms: Mapped[float]
    cache: Mapped[str | None] = mapped_column(Text)
    fallback_reason: Mapped[str | None] = mapped_column(Text)
