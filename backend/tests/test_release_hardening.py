"""Verify demo isolation and security headers at the API boundary."""

import httpx
import pytest
from pydantic import SecretStr

from app.api.rate_limit import MemoryRateLimiter
from app.config import Settings
from app.main import create_app


def _config(**updates: object) -> Settings:
    return Settings.model_construct(
        api_keys=SecretStr("release-fixture-only"),
        demo_mode=True,
    ).model_copy(update=updates)


def _client(config: Settings, *, peer: str = "127.0.0.1") -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=create_app(config, limiter=MemoryRateLimiter(clock=lambda: 8)),
            client=(peer, 12345),
        ),
        base_url="https://test",
    )


@pytest.mark.asyncio
async def test_demo_enforces_sample_scope_and_token_budget_without_export(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    emissions: list[bool] = []
    monkeypatch.setattr("app.agent.orchestrator.tracing_is_enabled", lambda: True)
    monkeypatch.setattr(
        "app.agent.orchestrator.export_langsmith", lambda *_: emissions.append(True)
    )
    config = _config(llm_providers="anthropic:unavailable,mock", demo_token_budget=200)
    async with _client(config) as client:
        path = "/api/v1/demo/triage"
        assert (await client.post(path, json={"sample_id": "missing"})).status_code == 404
        illegal = {"sample_id": "ssh-brute-force", "raw_text": "synthetic custom input"}
        assert (await client.post(path, json=illegal)).status_code == 422
        response = await client.post(path, json={"sample_id": "ssh-brute-force"})
        assert response.status_code == 200
        report = response.json()
        assert report["meta"]["model"] == "mock"
        assert report["status"] == "partial"
        assert 0 < report["meta"]["total_tokens"] <= 200
        assert not emissions
        for path in ("/api/v1/traces", "/api/v1/metrics/summary"):
            assert (await client.get(path)).status_code == 401


@pytest.mark.asyncio
async def test_demo_aggregate_limit_applies_across_public_clients() -> None:
    app = create_app(
        _config(demo_rate_limit=3, demo_global_rate_limit=2),
        limiter=MemoryRateLimiter(clock=lambda: 8),
    )
    for peer, status in [("192.0.2.1", 404), ("192.0.2.2", 404), ("192.0.2.3", 429)]:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=(peer, 12345)), base_url="http://test"
        ) as client:
            response = await client.post("/api/v1/demo/triage", json={"sample_id": "unknown"})
            assert response.status_code == status
            if status == 429:
                assert int(response.headers["Retry-After"]) > 0


@pytest.mark.asyncio
async def test_security_headers_cover_cors_preflight_and_plain_http_is_not_hsts() -> None:
    async with _client(_config(cors_origins=["https://dashboard.test"])) as client:
        response = await client.options(
            "/api/v1/triage",
            headers={
                "Origin": "https://dashboard.test",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert response.status_code == 200
        assert response.headers["Access-Control-Allow-Origin"] == "https://dashboard.test"
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["Strict-Transport-Security"] == "max-age=31536000"
        health = await client.get("http://test/api/v1/health")
        assert "Strict-Transport-Security" not in health.headers


def test_database_required_fails_closed_without_settings() -> None:
    with pytest.raises(RuntimeError, match="runtime database connection"):
        create_app(_config(database_required=True))
