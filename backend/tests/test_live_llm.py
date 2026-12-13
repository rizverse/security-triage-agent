"""Real-model smoke test with explicit opt-in and a configured provider."""

import os

import pytest

from app.agent.orchestrator import AgentOrchestrator
from app.api.routes_samples import list_samples
from app.config import Settings
from app.llm.factory import build_candidates
from app.tools.context import effective_tool_settings


@pytest.mark.asyncio
async def test_configured_live_model_can_run_triage() -> None:
    if os.environ.get("RUN_LIVE_LLM_TESTS") != "1":
        pytest.skip("Set RUN_LIVE_LLM_TESTS=1 to enable the live smoke test")
    settings = Settings()
    candidate = next((item for item in build_candidates(settings) if not item.demo), None)
    if candidate is None:
        pytest.skip("Configure a provider and its API key in LLM_PROVIDERS")
    settings = effective_tool_settings(settings, demo=True)
    alert = next(sample for sample in list_samples() if sample.id == "internal-scanner")
    result = await AgentOrchestrator(settings, candidates=[candidate]).run(alert)
    assert result.report.status == "complete", result.report.limitations
    assert not result.report.meta.demo_mode
    assert result.report.meta.total_tokens > 0
