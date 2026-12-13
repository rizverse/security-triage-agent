import asyncio

from httpx import ASGITransport, AsyncClient

from app.domain.schemas import Alert
from app.main import app
from app.tools.log_parser import parse_log_text


def test_samples_endpoint() -> None:
    async def request_samples() -> None:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            response = await client.get("/api/v1/samples")

        assert response.status_code == 200
        alerts = [Alert.model_validate(item) for item in response.json()]
        assert len(alerts) == 7
        assert {alert.id for alert in alerts} == {
            "ssh-brute-force",
            "encoded-powershell",
            "phishing-url",
            "outbound-c2-style",
            "internal-scanner",
            "malformed",
            "prompt-injection",
        }
        for alert in alerts:
            assert parse_log_text(alert.raw_text, alert.format_hint).ok

    asyncio.run(request_samples())
