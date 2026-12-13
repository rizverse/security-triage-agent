import base64
import json
from pathlib import Path
from urllib.parse import parse_qs

import httpx
import pytest
import respx
from pydantic import SecretStr

from app.tools.executor import ToolExecutor, ToolPolicy
from app.tools.reputation import ProviderRouter, lookup_ip_reputation, lookup_url_reputation
from app.tools.reputation.models import IPInput, ReputationEnvelope, ReputationResult, URLInput
from app.tools.reputation.providers import (
    ABUSEIPDB_CHECK,
    URLHAUS_API,
    VIRUSTOTAL_API,
    AbuseIPDB,
    URLhaus,
    VirusTotal,
)

_FIXTURES = json.loads(
    (Path(__file__).parents[1] / "data/fixtures/reputation_responses.json").read_bytes()
)
_KEY = SecretStr("fixture-key")
_IP = "8.8.8.8"
_URL = "https://example.test/path"


async def _no_sleep(_: float) -> None:
    pass


def _router(
    client: httpx.AsyncClient,
    *,
    abuse_key: SecretStr | None = _KEY,
) -> ProviderRouter:
    vt = VirusTotal(client, _KEY, 1)
    return ProviderRouter(
        ToolExecutor(sleep=_no_sleep, jitter=lambda: 0.0),
        (AbuseIPDB(client, abuse_key, 1), vt),
        (vt, URLhaus(client, _KEY, 1)),
        ToolPolicy(attempts=2),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("provider", ["abuseipdb", "virustotal", "urlhaus"])
@pytest.mark.parametrize(
    "scenario",
    [
        "success",
        "malicious",
        "clean",
        "not_found",
        "rate_limited",
        "server_error",
        "malformed",
        "timeout",
    ],
)
async def test_provider_fixtures(provider: str, scenario: str) -> None:
    fixture = _FIXTURES[provider][scenario]
    executor = ToolExecutor(sleep=_no_sleep, jitter=lambda: 0.0)
    async with httpx.AsyncClient() as client, respx.mock(assert_all_called=True) as mock:
        if provider == "abuseipdb":
            adapter = AbuseIPDB(client, _KEY, 1)
            route = mock.get(ABUSEIPDB_CHECK)
        elif provider == "virustotal":
            adapter = VirusTotal(client, _KEY, 1)
            route = mock.get(f"{VIRUSTOTAL_API}/ip_addresses/{_IP}")
        else:
            adapter = URLhaus(client, _KEY, 1)
            route = mock.post(f"{URLHAUS_API}/url/")

        if fixture.get("exception") == "read_timeout":
            route.mock(side_effect=httpx.ReadTimeout("fixture timeout"))
        elif "body" in fixture:
            route.respond(fixture["status"], content=fixture["body"])
        else:
            route.respond(fixture["status"], json=fixture["json"])

        if provider == "urlhaus":

            async def lookup_url(data: URLInput) -> ReputationResult:
                return await adapter.lookup_url(data.url)

            result = await executor.execute(
                {"url": _URL},
                URLInput,
                ReputationResult,
                lookup_url,
                provider=provider,
            )
        else:

            async def lookup_ip(data: IPInput) -> ReputationResult:
                return await adapter.lookup_ip(data.ip)

            result = await executor.execute(
                {"ip": _IP},
                IPInput,
                ReputationResult,
                lookup_ip,
                provider=provider,
            )

    errors = {
        "not_found": "not_found",
        "rate_limited": "http_429",
        "server_error": "http_500",
        "malformed": "invalid_response",
        "timeout": "timeout",
    }
    if scenario == "clean" and provider == "urlhaus":
        assert result.error == "not_found"
    elif scenario in errors:
        assert not result.ok and result.error == errors[scenario]
    else:
        assert result.ok and result.data is not None
        expected = (
            "malicious"
            if provider == "urlhaus" or scenario == "malicious"
            else ("suspicious" if scenario == "success" else "clean")
        )
        assert result.data.verdict == expected
        assert result.data.raw_ref
        assert result.data.last_seen is not None
    assert route.call_count == (2 if scenario in {"rate_limited", "server_error", "timeout"} else 1)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "address",
    [
        "10.0.0.1",
        "169.254.169.254",
        "127.0.0.1",
        "::1",
        "192.0.2.5",
        "224.0.0.1",
        "::ffff:10.1.2.3",
        "100[.]64[.]1[.]1",
    ],
)
async def test_private_ips_short_circuit(address: str) -> None:
    async with httpx.AsyncClient() as client, respx.mock(assert_all_called=False) as mock:
        result = await _router(client).lookup_ip(address)
    assert result.ok and result.data is not None
    assert result.data.verdict == "internal"
    assert mock.calls.call_count == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "target",
    [
        "http://localhost",
        "https://sub.localhost.",
        "http://127.0.0.1",
        "http://10.2.3.4",
        "https://192.168.5.1",
        "http://169.254.169.254/",
        "file:///example",
        "gopher://example.test",
        "http://user@evil.com",
        "http://example.test%40localhost",
        "http://[::1]",
        "http://[::ffff:127.0.0.1]",
        "http://2130706433",
        "http://0x7f000001",
        "http://0177.0.0.1",
        "http://0x7f.1",
        "http://127.0.0.1.",
        "http://127[.]0[.]0[.]1",
        "http://host.internal",
        "http://public.example.test\\@127.0.0.1",
        "http://１２７。０。０。１",
    ],
)
async def test_ssrf_targets_never_leave_the_process(target: str) -> None:
    async with httpx.AsyncClient() as client, respx.mock(assert_all_called=False) as mock:
        result = await _router(client).lookup_url(target)
    assert not result.ok and result.error == "invalid_input"
    assert mock.calls.call_count == 0


@pytest.mark.asyncio
async def test_primary_success_with_refanged_ip() -> None:
    async with httpx.AsyncClient() as client, respx.mock(assert_all_called=False) as mock:
        primary = mock.get(ABUSEIPDB_CHECK).respond(
            200, json=_FIXTURES["abuseipdb"]["clean"]["json"]
        )
        fallback = mock.get(f"{VIRUSTOTAL_API}/ip_addresses/{_IP}").respond(500)
        result = await _router(client).lookup_ip("8[.]8[.]8[.]8")
    assert result.ok and result.provider == "abuseipdb" and not result.from_fallback
    assert primary.calls.last.request.url.params["ipAddress"] == _IP
    assert not fallback.called


@pytest.mark.asyncio
@pytest.mark.parametrize("configured", [True, False])
async def test_ip_fallback_from_rate_limit_or_missing_key(configured: bool) -> None:
    async with httpx.AsyncClient() as client, respx.mock(assert_all_called=False) as mock:
        primary = mock.get(ABUSEIPDB_CHECK).respond(429)
        fallback = mock.get(f"{VIRUSTOTAL_API}/ip_addresses/{_IP}").respond(
            200,
            json=_FIXTURES["virustotal"]["clean"]["json"],
        )
        result = await _router(client, abuse_key=_KEY if configured else None).lookup_ip(_IP)
    assert result.ok and result.provider == "virustotal" and result.from_fallback
    assert result.data is not None
    assert result.data.fallback_reason == (
        "abuseipdb:http_429" if configured else "abuseipdb:not_configured"
    )
    assert primary.call_count == (2 if configured else 0)
    assert fallback.call_count == 1


@pytest.mark.asyncio
async def test_both_providers_fail_cleanly() -> None:
    async with httpx.AsyncClient() as client, respx.mock as mock:
        primary = mock.get(ABUSEIPDB_CHECK).respond(500)
        fallback = mock.get(f"{VIRUSTOTAL_API}/ip_addresses/{_IP}").respond(403)
        result = await _router(client).lookup_ip(_IP)
    assert not result.ok and result.error == "unavailable"
    assert primary.call_count == 2 and fallback.call_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("is_domain", [True, False])
async def test_refanged_url_and_domain_go_only_to_fixed_provider_apis(is_domain: bool) -> None:
    refanged = "example.test" if is_domain else _URL
    identifier = (
        refanged
        if is_domain
        else base64.urlsafe_b64encode(
            refanged.encode(),
        )
        .decode()
        .rstrip("=")
    )
    collection = "domains" if is_domain else "urls"
    target = "host" if is_domain else "url"
    async with httpx.AsyncClient() as client, respx.mock as mock:
        mock.get(f"{VIRUSTOTAL_API}/{collection}/{identifier}").respond(404)
        fallback = mock.post(f"{URLHAUS_API}/{target}/").respond(
            200,
            json=_FIXTURES["urlhaus"]["malicious"]["json"],
        )
        result = await _router(client).lookup_url(
            "example[.]test" if is_domain else "hxxps[:]//example[.]test/path"
        )
    assert result.ok and result.from_fallback and result.provider == "urlhaus"
    assert parse_qs(fallback.calls.last.request.content.decode()) == {target: [refanged]}
    assert fallback.calls.last.request.headers["Auth-Key"] == "fixture-key"


@pytest.mark.asyncio
async def test_langchain_wrappers_validate_and_execute() -> None:
    with respx.mock(assert_all_called=False) as mock:
        internal = await lookup_ip_reputation.ainvoke({"ip": "::1"})
        blocked = await lookup_url_reputation.ainvoke({"url": "http://localhost"})
    assert ReputationEnvelope.model_validate_json(internal).provider == "internal"
    assert ReputationEnvelope.model_validate_json(blocked).error == "invalid_input"
    assert mock.calls.call_count == 0


@pytest.mark.asyncio
async def test_reputation_provider_does_not_follow_redirects() -> None:
    async with (
        httpx.AsyncClient(follow_redirects=True) as client,
        respx.mock(
            assert_all_called=False,
        ) as mock,
    ):
        route = mock.get(ABUSEIPDB_CHECK).respond(302, headers={"Location": "https://example.test"})
        fallback = mock.get(f"{VIRUSTOTAL_API}/ip_addresses/{_IP}").respond(
            200,
            json=_FIXTURES["virustotal"]["clean"]["json"],
        )
        untrusted = mock.get("https://example.test").respond(200)
        result = await _router(client).lookup_ip(_IP)
    assert result.ok and result.from_fallback
    assert result.data is not None and result.data.fallback_reason == "abuseipdb:http_302"
    assert route.call_count == 1 and fallback.call_count == 1
    assert not untrusted.called
