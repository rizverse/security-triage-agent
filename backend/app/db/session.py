"""SQLAlchemy connection options for direct and PgBouncer PostgreSQL URLs."""

from typing import Any
from uuid import uuid4

from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.pool import NullPool


def asyncpg_options(database_url: str) -> tuple[URL, dict[str, Any]]:
    """Translate libpq-specific URL settings for asyncpg."""
    url = make_url(database_url)
    if url.get_backend_name() not in {"postgres", "postgresql"}:
        raise ValueError("Expected a PostgreSQL URL")
    options: dict[str, Any] = {
        "statement_cache_size": 0,
        "prepared_statement_cache_size": 0,
        "prepared_statement_name_func": lambda: f"astta_{uuid4().hex}",
        "timeout": 5,
        "command_timeout": 5,
    }
    sslmode = url.query.get("sslmode")
    if isinstance(sslmode, str):
        options["ssl"] = False if sslmode == "disable" else sslmode
    return (
        url.difference_update_query(
            ["sslmode", "channel_binding", "statement_cache_size", "prepared_statement_cache_size"]
        ).set(drivername="postgresql+asyncpg"),
        options,
    )


def trace_engine(database_url: str) -> AsyncEngine:
    """Create an engine with no application-side connection pool."""
    url, options = asyncpg_options(database_url)
    return create_async_engine(url, poolclass=NullPool, connect_args=options, hide_parameters=True)
