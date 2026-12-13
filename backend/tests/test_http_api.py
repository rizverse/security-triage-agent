"""Offline integration tests for the Phase 7 HTTP contract."""

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from starlette.types import Message, Scope

from app.agent.orchestrator import AgentOrchestrator, TriageRun
from app.api.routes_samples import list_samples
from app.config import Settings
from app.domain.schemas import Alert, TriageReport
from app.main import create_app

_KEY = {"X-API-Key": "phase-seven-test-key"}
_ALERT = list_samples()[0].model_dump(mode="json")


def _client(*, address: str = "198.51.100.8", **settings: Any) -> httpx.AsyncClient:
    config = Settings(_env_file=None).model_copy(
        update={"database_url": None, "api_keys": SecretStr(_KEY["X-API-Key"]), **settings},
    )
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(config), client=(address, 1234)),
        base_url="http://test",
    )


@pytest.mark.asyncio
async def test_authorized_triage_traces_and_metrics() -> None:
    async with _client() as client:
        assert (await client.get("/api/v1/health")).json() == {"status": "ok"}
        assert (await client.get("/api/v1/ready")).json() == {"status": "ready"}
        assert len((await client.get("/api/v1/samples")).json()) == 7
        for _ in range(2):
            response = await client.post("/api/v1/triage", json=_ALERT, headers=_KEY)
            assert response.status_code == 200
        report = TriageReport.model_validate(response.json())
        assert report.meta.cache == "hit"
        trace = await client.get(f"/api/v1/traces/{report.meta.trace_id}", headers=_KEY)
        assert trace.json()["report"] == response.json()
        assert len((await client.get("/api/v1/traces?limit=1", headers=_KEY)).json()["items"]) == 1
        metrics = (await client.get("/api/v1/metrics/summary", headers=_KEY)).json()
        assert metrics["cache_hit_rate"] == 0.5
        assert metrics["tokens_saved"] > 0 and metrics["avg_latency_ms"] >= 0
        assert metrics["fallback_rate"] == metrics["validation_repair_rate"] == 0


@pytest.mark.asyncio
async def test_auth_and_problem_documents_hide_inputs() -> None:
    async with _client() as client:
        sensitive = "fixture-sensitive-input"
        for path in ("/api/v1/traces", "/api/v1/metrics/summary"):
            response = await client.get(path, headers={"X-API-Key": sensitive})
            assert response.status_code == 401
            assert response.headers["content-type"] == "application/problem+json"
            assert sensitive not in response.text
        missing = await client.post("/api/v1/triage", json=_ALERT)
        assert missing.status_code == 401
        invalid = await client.post(
            "/api/v1/triage",
            json={"raw_text": " ", sensitive: sensitive},
            headers=_KEY,
        )
        assert invalid.status_code == 422 and sensitive not in invalid.text
        assert invalid.json()["status"] == 422 and invalid.json()["errors"]
        assert invalid.headers["x-content-type-options"] == "nosniff"


@pytest.mark.asyncio
async def test_body_limit_applies_to_content_length_and_chunked_input() -> None:
    async def chunks() -> AsyncIterator[bytes]:
        yield b'{"raw_text":"'
        yield b"x" * 100
        yield b'"}'

    async with _client(api_max_body_bytes=64) as client:
        for content in (b"x" * 100, chunks()):
            response = await client.post(
                "/api/v1/triage",
                content=content,
                headers={**_KEY, "Content-Type": "application/json"},
            )
            assert response.status_code == 413
            assert response.headers["content-type"] == "application/problem+json"
        response = await client.post("/api/v1/triage", content=b"x", headers=_KEY)
        assert response.status_code == 415


@pytest.mark.asyncio
async def test_rate_limit_shared_across_authenticated_routes() -> None:
    async with _client(api_rate_limit=2) as client:
        assert (await client.get("/api/v1/traces", headers=_KEY)).status_code == 200
        assert (await client.get("/api/v1/metrics/summary", headers=_KEY)).status_code == 200
        blocked = await client.get("/api/v1/traces", headers=_KEY)
        assert blocked.status_code == 429 and int(blocked.headers["retry-after"]) > 0
        assert blocked.json()["status"] == 429


@pytest.mark.asyncio
async def test_public_demo_only_runs_samples_and_ignores_spoofed_forwarding() -> None:
    async with _client(demo_mode=True, demo_rate_limit=2) as client:
        path = "/api/v1/demo/triage"
        assert (await client.post(path, json={"sample_id": "missing"})).status_code == 404
        allowed = await client.post(path, json={"sample_id": _ALERT["id"]})
        assert allowed.status_code == 200 and allowed.json()["meta"]["demo_mode"]
        blocked = await client.post(
            path,
            json={"sample_id": _ALERT["id"]},
            headers={"X-Forwarded-For": "192.0.2.1"},
        )
        assert blocked.status_code == 429
        assert (await client.get("/api/v1/traces")).status_code == 401
    async with _client() as client:
        assert (await client.post(path, json={"sample_id": _ALERT["id"]})).status_code == 404


@pytest.mark.asyncio
async def test_live_sse_uses_ordered_steps_then_report() -> None:
    async with _client() as client:
        response = await client.post(
            "/api/v1/triage?stream=true&no_cache=true",
            json=_ALERT,
            headers=_KEY,
        )
        assert response.headers["content-type"].startswith("text/event-stream")
        frames = response.text.strip().split("\n\n")
        assert frames[0].startswith("event: step\n") and frames[-1].startswith("event: report\n")
        steps = [
            json.loads(line.removeprefix("data: "))
            for frame in frames[:-1]
            for line in frame.splitlines()
            if line.startswith("data: ")
        ]
        assert [item["step_id"] for item in steps] == [f"s{i}" for i in range(1, len(steps) + 1)]
        assert all("inputs" not in item and "outputs" not in item for item in steps)
        TriageReport.model_validate_json(frames[-1].split("\ndata: ", 1)[1])


@pytest.mark.asyncio
async def test_cors_is_allowlisted_and_openapi_describes_both_media_types() -> None:
    async with _client(cors_origins=["https://dashboard.example.test"]) as client:
        path = "/api/v1/triage"
        headers = {
            "Access-Control-Request-Method": "POST",
            "Origin": "https://dashboard.example.test",
        }
        allowed = await client.options(
            path, headers={**headers, "Access-Control-Request-Headers": "X-API-Key"}
        )
        assert allowed.headers["access-control-allow-origin"] == headers["Origin"]
        denied = await client.options(
            path, headers={**headers, "Origin": "https://other.example.test"}
        )
        assert "access-control-allow-origin" not in denied.headers
        schema = (await client.get("/openapi.json")).json()
        triage = schema["paths"][path]["post"]
        assert triage["security"]
        assert set(triage["responses"]["200"]["content"]) == {
            "application/json",
            "text/event-stream",
        }
        assert "application/problem+json" in triage["responses"]["401"]["content"]


@pytest.mark.asyncio
async def test_sse_delivers_first_step_before_triage_can_finish(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    release = asyncio.Event()
    incoming: asyncio.Queue[Message] = asyncio.Queue()
    await incoming.put({"type": "http.request", "body": json.dumps(_ALERT).encode()})
    original = AgentOrchestrator.run

    async def gated(self: AgentOrchestrator, alert: Alert, **options: Any) -> TriageRun:
        result = await original(self, alert, **options)
        await release.wait()
        return result

    sent: list[bytes] = []

    async def send(message: Message) -> None:
        if message["type"] == "http.response.body":
            body = message.get("body", b"")
            if not sent:
                assert body.startswith(b"event: step\n") and not release.is_set()
                release.set()
            sent.append(body)

    monkeypatch.setattr(AgentOrchestrator, "run", gated)
    config = Settings(_env_file=None).model_copy(
        update={"database_url": None, "api_keys": SecretStr(_KEY["X-API-Key"])}
    )
    scope: Scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "method": "POST",
        "path": "/api/v1/triage",
        "query_string": b"stream=true",
        "headers": [
            (b"content-type", b"application/json"),
            (b"x-api-key", _KEY["X-API-Key"].encode()),
        ],
    }
    async with asyncio.timeout(15):
        await create_app(config)(scope, incoming.get, send)
    assert any(body.startswith(b"event: report\n") for body in sent)
