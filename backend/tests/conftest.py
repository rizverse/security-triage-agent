"""Keep tests independent of developer dotenv credentials."""

import pytest

from app.asyncio_compat import configure_event_loop
from app.config import Settings


def pytest_configure() -> None:
    """Only use process environment variables or explicitly supplied dotenv files."""
    configure_event_loop()
    Settings.model_config["env_file"] = None


@pytest.fixture(autouse=True)
def disable_network_exporters(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only exercise exporters explicitly injected by a test."""
    monkeypatch.setenv("LANGSMITH_TRACING", "false")
    monkeypatch.setenv("LANGCHAIN_TRACING_V2", "false")
    monkeypatch.setenv("TRACE_OTEL_ENABLED", "false")
