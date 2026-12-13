"""Read and write complete redacted traces in memory or PostgreSQL."""

from datetime import datetime
from typing import Protocol
from uuid import UUID

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.config import Settings
from app.db.models import TraceStepRow, TriageRunRow
from app.db.session import trace_engine
from app.domain.enums import ReportStatus, Severity, Verdict
from app.domain.schemas import DomainModel, TraceStep, TriageReport


class TraceSummary(DomainModel):
    """List entry for a stored run."""

    trace_id: UUID
    created_at: datetime
    status: ReportStatus
    verdict: Verdict
    severity: Severity
    model: str
    duration_ms: float


class StoredTrace(DomainModel):
    """Self-contained redacted trace export with flat, ordered steps."""

    trace_id: UUID
    alert_hash: str
    created_at: datetime
    input_redacted: JsonValue
    report: TriageReport
    steps: list[TraceStep]


class TraceStore(Protocol):
    """Boundary for run persistence and retrieval."""

    async def save(self, trace: StoredTrace) -> None:
        """Save the report and all steps together."""
        ...

    async def get(self, trace_id: UUID) -> StoredTrace | None:
        """Fetch a full trace by its run UUID."""
        ...

    async def list(
        self, *, limit: int, offset: int, status: ReportStatus | None, verdict: Verdict | None
    ) -> list[TraceSummary]:
        """Read a newest-first page of matching runs."""
        ...


class MemoryTraceStore:
    """Keep redacted traces in one process for offline use."""

    def __init__(self) -> None:
        self._traces: dict[UUID, StoredTrace] = {}

    async def save(self, trace: StoredTrace) -> None:
        """Store a copy of the redacted record."""
        self._traces[trace.trace_id] = trace.model_copy(deep=True)

    async def get(self, trace_id: UUID) -> StoredTrace | None:
        """Read a detached copy of the stored run."""
        trace = self._traces.get(trace_id)
        return trace.model_copy(deep=True) if trace else None

    async def list(
        self, *, limit: int, offset: int, status: ReportStatus | None, verdict: Verdict | None
    ) -> list[TraceSummary]:
        """Read a filtered page in reverse creation order."""
        matching = (
            trace
            for trace in self._traces.values()
            if (status is None or trace.report.status == status)
            and (verdict is None or trace.report.verdict == verdict)
        )
        ordered = sorted(
            matching, key=lambda trace: (trace.created_at, trace.trace_id), reverse=True
        )
        return [
            TraceSummary(
                trace_id=trace.trace_id,
                created_at=trace.created_at,
                status=trace.report.status,
                verdict=trace.report.verdict,
                severity=trace.report.severity,
                model=trace.report.meta.model,
                duration_ms=trace.report.meta.duration_ms,
            )
            for trace in ordered[offset : offset + limit]
        ]


class PostgresTraceStore:
    """Persist a trace atomically using a fresh async Postgres connection."""

    def __init__(self, database_url: str, *, engine: AsyncEngine | None = None) -> None:
        self._database_url = database_url
        self._engine = engine

    @property
    def engine(self) -> AsyncEngine:
        """Initialize the engine lazily so configuration errors are recoverable."""
        if self._engine is None:
            self._engine = trace_engine(self._database_url)
        return self._engine

    async def save(self, trace: StoredTrace) -> None:
        """Insert a run and its steps in one transaction."""
        report = trace.report
        async with AsyncSession(self.engine) as session, session.begin():
            session.add(
                TriageRunRow(
                    id=trace.trace_id,
                    alert_hash=trace.alert_hash,
                    input_redacted=trace.input_redacted,
                    report_json=report.model_dump(mode="json"),
                    status=report.status,
                    verdict=report.verdict,
                    severity=report.severity,
                    cache_status=report.meta.cache,
                    model=report.meta.model,
                    tokens_in=sum(step.tokens_in or 0 for step in trace.steps),
                    tokens_out=sum(step.tokens_out or 0 for step in trace.steps),
                    cost_usd=report.meta.cost_usd,
                    duration_ms=report.meta.duration_ms,
                    created_at=trace.created_at,
                )
            )
            await session.flush()
            session.add_all(
                [
                    TraceStepRow(
                        id=step.step_id,
                        trace_id=trace.trace_id,
                        input_json=step.inputs,
                        output_json=step.outputs,
                        **step.model_dump(exclude={"step_id", "inputs", "outputs"}),
                    )
                    for step in trace.steps
                ]
            )

    async def get(self, trace_id: UUID) -> StoredTrace | None:
        """Load a report and its steps in recording order."""
        async with AsyncSession(self.engine) as session:
            row = await session.get(TriageRunRow, trace_id)
            if row is None:
                return None
            steps = await session.scalars(
                select(TraceStepRow).where(TraceStepRow.trace_id == trace_id)
            )
            recorded = sorted(steps, key=lambda step: int(step.id[1:]))
            return StoredTrace(
                trace_id=row.id,
                created_at=row.created_at,
                alert_hash=row.alert_hash,
                input_redacted=row.input_redacted,
                report=TriageReport.model_validate(row.report_json),
                steps=[
                    TraceStep.model_validate(
                        {
                            **{
                                key: getattr(step, key)
                                for key in TraceStep.model_fields
                                if key not in {"step_id", "inputs", "outputs"}
                            },
                            "step_id": step.id,
                            "inputs": step.input_json,
                            "outputs": step.output_json,
                        }
                    )
                    for step in recorded
                ],
            )

    async def list(
        self, *, limit: int, offset: int, status: ReportStatus | None, verdict: Verdict | None
    ) -> list[TraceSummary]:
        """Select only summary columns for the requested page."""
        run = TriageRunRow
        query = select(
            run.id.label("trace_id"),
            run.created_at,
            run.status,
            run.verdict,
            run.severity,
            run.model,
            run.duration_ms,
        )
        if status is not None:
            query = query.where(run.status == status)
        if verdict is not None:
            query = query.where(run.verdict == verdict)
        query = query.order_by(run.created_at.desc(), run.id.desc()).offset(offset).limit(limit)
        async with AsyncSession(self.engine) as session:
            return [
                TraceSummary.model_validate(row)
                for row in (await session.execute(query)).mappings()
            ]


def build_trace_store(settings: Settings) -> TraceStore:
    """Use Postgres when the runtime URL is present and nonempty."""
    url = settings.database_url
    if url is not None and url.get_secret_value().strip():
        return PostgresTraceStore(url.get_secret_value())
    return MemoryTraceStore()
