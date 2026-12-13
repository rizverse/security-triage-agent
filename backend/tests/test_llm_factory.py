import logging
from typing import Any

import pytest
from pydantic import SecretStr

from app.config import Settings
from app.llm.factory import build_candidates
from app.llm.mock_llm import MockLLM


def test_missing_key_is_logged_and_uses_mock(caplog: pytest.LogCaptureFixture) -> None:
    settings = Settings(llm_providers="openai:example", openai_api_key=SecretStr(""))
    with caplog.at_level(logging.INFO):
        (candidate,) = build_candidates(settings)
    assert isinstance(candidate.model, MockLLM)
    assert candidate.demo
    assert "missing API key" in caplog.text


def test_factory_preserves_available_candidates_and_uses_explicit_settings(monkeypatch) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    def init(model: str, **kwargs: Any) -> MockLLM:
        calls.append((model, kwargs))
        return MockLLM()

    monkeypatch.setattr("app.llm.factory.init_chat_model", init)
    settings = Settings(
        llm_providers="anthropic:example-a,openai:example-b,mock,google_genai:example-g",
        anthropic_api_key=SecretStr(""),
        openai_api_key=SecretStr("fixture-key"),
        google_api_key=SecretStr("fixture-key"),
        llm_timeout_s=7,
    )

    assert [candidate.label for candidate in build_candidates(settings)] == [
        "openai:example-b",
        "mock",
        "google_genai:example-g",
    ]
    assert [name for name, _ in calls] == ["example-b", "example-g"]
    for _, arguments in calls:
        assert arguments["temperature"] == 0
        assert arguments["timeout"] == 7
        assert arguments["max_retries"] == 0
