"""Keep effective tool settings isolated to each triage run."""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from app.config import Settings

_current: ContextVar[Settings | None] = ContextVar("triage_tool_settings", default=None)


def current_tool_settings() -> Settings:
    """Use the current run settings or ordinary environment settings."""
    settings = _current.get()
    return settings if settings is not None else Settings()


def effective_tool_settings(settings: Settings, *, demo: bool) -> Settings:
    """Keep demo tools offline regardless of locally configured credentials."""
    if not demo:
        return settings
    return settings.model_copy(
        update={
            "database_url": None,
            "abuseipdb_api_key": None,
            "virustotal_api_key": None,
            "urlhaus_auth_key": None,
            "openai_api_key": None,
            "embedding_provider": "fake",
        }
    )


@contextmanager
def tool_settings(settings: Settings) -> Iterator[None]:
    """Share effective settings with tools for the lifetime of an invocation."""
    token = _current.set(settings)
    try:
        yield
    finally:
        _current.reset(token)
