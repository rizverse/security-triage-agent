"""Opt-in integration test using disposable, schema-qualified trace tables."""

from uuid import uuid4

import pytest
from langchain_core.messages.tool import ToolCall
from sqlalchemy.schema import CreateSchema, DropSchema

from app.agent.evidence import Evidence
from app.agent.orchestrator import AgentOrchestrator
from app.api.routes_samples import list_samples
from app.config import Settings
from app.db.models import Base
from app.db.session import trace_engine
from app.domain.enums import ReportStatus, Verdict
from app.llm.factory import Candidate
from app.llm.mock_llm import MockLLM
from app.observability.store import PostgresTraceStore


class _InvalidPlan(MockLLM):
    def _plan(self, evidence: Evidence) -> list[ToolCall]:
        return [ToolCall(name="parse_logs", args={}, id="duplicate") for _ in range(2)]


@pytest.mark.asyncio
async def test_postgres_persists_and_paginates_isolated_traces() -> None:
    settings = Settings()
    url = settings.database_url
    if url is None or not url.get_secret_value().strip():
        pytest.skip("DATABASE_URL is unset")

    schema = f"trace_test_{uuid4().hex}"
    engine = trace_engine(url.get_secret_value())
    scoped = engine.execution_options(schema_translate_map={None: schema})
    store = PostgresTraceStore(url.get_secret_value(), engine=scoped)
    try:
        async with scoped.begin() as connection:
            await connection.execute(CreateSchema(schema))
            await connection.run_sync(Base.metadata.create_all)

        agent = AgentOrchestrator(Settings.model_validate({"llm_providers": "mock"}), store=store)
        samples = list_samples()
        first, second = [await agent.run(sample, no_cache=True) for sample in samples[:2]]
        partial = await AgentOrchestrator(
            Settings.model_validate({"llm_providers": "mock", "agent_max_steps": 1}),
            store=store,
        ).run(samples[0], no_cache=True)
        trace = await store.get(first.trace.trace_id)
        assert trace is not None
        assert trace.steps == first.trace.steps and trace.report == first.report
        assert await store.get(uuid4()) is None

        page = await store.list(limit=1, offset=0, status=None, verdict=None)
        assert [row.trace_id for row in page] == [partial.trace.trace_id]
        page = await store.list(limit=2, offset=1, status=None, verdict=None)
        assert [row.trace_id for row in page] == [second.trace.trace_id, first.trace.trace_id]
        page = await store.list(
            limit=10, offset=0, status=ReportStatus.PARTIAL, verdict=Verdict.INCONCLUSIVE
        )
        assert [row.trace_id for row in page] == [partial.trace.trace_id]
        assert (
            await store.list(
                limit=10, offset=0, status=ReportStatus.COMPLETE, verdict=Verdict.INCONCLUSIVE
            )
            == []
        )
        failed = await AgentOrchestrator(
            Settings(llm_providers="mock"),
            candidates=[Candidate("mock", "mock", _InvalidPlan(), demo=True)],
            store=store,
        ).run(samples[0], no_cache=True)
        page = await store.list(
            limit=10, offset=0, status=ReportStatus.FAILED, verdict=Verdict.INCONCLUSIVE
        )
        assert [row.trace_id for row in page] == [failed.trace.trace_id]
        trace = await store.get(failed.trace.trace_id)
        assert trace is not None and trace.report == failed.report and trace.steps
    finally:
        async with engine.begin() as connection:
            await connection.execute(DropSchema(schema, cascade=True, if_exists=True))
        await engine.dispose()
