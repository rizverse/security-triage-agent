import asyncio

import pytest
from httpx import ASGITransport, AsyncClient

from app.main import app


@pytest.mark.parametrize("path", ["/health", "/api/v1/health"])
def test_health_returns_ok(path: str) -> None:
    async def request_health() -> None:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            response = await client.get(path)

        assert response.status_code == 200
        assert response.json() == {"status": "ok"}

    asyncio.run(request_health())
