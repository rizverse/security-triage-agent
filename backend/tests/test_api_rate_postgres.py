"""Opt-in distributed quota test using a disposable schema."""

import asyncio
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, text
from sqlalchemy.schema import CreateSchema, DropSchema

from app.api.rate_limit import PostgresRateLimiter
from app.config import Settings
from app.db.session import trace_engine


@pytest.mark.asyncio
async def test_distributed_rate_limit_counts_concurrent_connections() -> None:
    settings = Settings()
    url = settings.database_url
    if url is None or not url.get_secret_value().strip():
        pytest.skip("DATABASE_URL is unset")
    schema = f"rate_test_{uuid4().hex}"
    engine = trace_engine(url.get_secret_value())
    created = False

    def upgrade(sync: Connection) -> None:
        config = Config("alembic.ini")
        config.attributes.update(connection=sync, schema=schema)
        command.stamp(config, "0003_caches")
        command.upgrade(config, "head")

    try:
        async with engine.begin() as conn:
            await conn.execute(CreateSchema(schema))
            await conn.execute(text(f'SET LOCAL search_path TO "{schema}", public'))
            await conn.run_sync(upgrade)
        created = True
        first, second = [
            PostgresRateLimiter(url.get_secret_value(), schema=schema, engine=engine)
            for _ in range(2)
        ]
        await first.ready()
        results = await asyncio.gather(
            *(
                limiter.consume("api", "fixture", 3, 86400)
                for limiter in (first, second, first, second, first, second)
            ),
        )
        assert results.count(None) == 3
        assert await second.consume("demo", "fixture", 3, 86400) is None
    except Exception as error:
        sqlstate = getattr(getattr(error, "orig", error), "sqlstate", None)
        pytest.fail(
            f"Rate-limit check failed on postgresql://*** ({type(error).__name__}, {sqlstate})",
            pytrace=False,
        )
    finally:
        if created:
            async with engine.begin() as conn:
                await conn.execute(DropSchema(schema, cascade=True, if_exists=True))
        await engine.dispose()
