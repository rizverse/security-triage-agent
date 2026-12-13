"""Opt-in migration and cache roundtrip in a disposable PostgreSQL schema."""

from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, inspect, text
from sqlalchemy.schema import CreateSchema, DropSchema

from app.agent.orchestrator import AgentOrchestrator
from app.api.routes_samples import list_samples
from app.cache.postgres import PostgresCache
from app.config import Settings
from app.db.session import trace_engine
from app.observability.store import MemoryTraceStore


@pytest.mark.asyncio
async def test_migration_and_cache_roundtrip_in_temporary_schema() -> None:
    settings = Settings()
    url = settings.database_url
    if url is None or not url.get_secret_value().strip():
        pytest.skip("DATABASE_URL is unset")

    schema = f"cache_test_{uuid4().hex}"
    engine = trace_engine(url.get_secret_value())
    created = False
    try:
        async with engine.begin() as connection:
            await connection.execute(CreateSchema(schema))
            await connection.execute(text(f'SET LOCAL search_path TO "{schema}", public'))

            def upgrade(sync: Connection) -> None:
                config = Config("alembic.ini")
                config.attributes.update(connection=sync, schema=schema)
                command.stamp(config, "0002_triage_traces")
                command.upgrade(config, "0003_caches")
                indexes = inspect(sync).get_indexes("semantic_cache", schema=schema)
                assert {row["name"] for row in indexes} >= {"ix_semantic_cache_embedding"}

            await connection.run_sync(upgrade)
        created = True

        agent = AgentOrchestrator(
            settings.model_copy(update={"llm_providers": "mock", "log_level": "WARNING"}),
            cache_store=PostgresCache(url.get_secret_value(), schema=schema, engine=engine),
            store=MemoryTraceStore(),
        )
        alert = next(item for item in list_samples() if item.id == "ssh-brute-force")
        original = await agent.run(alert)
        hit = await agent.run(alert)
        rewrite = await agent.run(
            alert.model_copy(update={"raw_text": alert.raw_text + " observed"})
        )
        changed = await agent.run(
            alert.model_copy(
                update={
                    "raw_text": alert.raw_text.replace("203.0.113.8", "203.0.113.9"),
                }
            )
        )
        assert original.report.meta.cache == changed.report.meta.cache == "miss"
        assert (
            hit.report.meta.cached_from
            == rewrite.report.meta.cached_from
            == original.trace.trace_id
        )

        def downgrade(sync: Connection) -> None:
            config = Config("alembic.ini")
            config.attributes.update(connection=sync, schema=schema)
            command.downgrade(config, "0002_triage_traces")
            assert not inspect(sync).has_table("semantic_cache", schema=schema)
            assert not inspect(sync).has_table("tool_cache", schema=schema)

        async with engine.begin() as connection:
            await connection.execute(text(f'SET LOCAL search_path TO "{schema}", public'))
            await connection.run_sync(downgrade)
    except Exception as error:
        underlying = getattr(error, "orig", error)
        state = getattr(underlying, "sqlstate", None)
        pytest.fail(
            f"Cache integration failed on postgresql://*** ({type(error).__name__}, {state})",
            pytrace=False,
        )
    finally:
        if created:
            async with engine.begin() as connection:
                await connection.execute(DropSchema(schema, cascade=True, if_exists=True))
        await engine.dispose()
