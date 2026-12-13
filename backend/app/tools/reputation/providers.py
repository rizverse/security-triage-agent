"""Async adapters for fixed passive reputation API endpoints."""

import base64
import hashlib
from abc import ABC, abstractmethod
from datetime import UTC, datetime

import httpx
from pydantic import BaseModel, Field, SecretStr

from app.tools.executor import ToolFailure
from app.tools.network import request_json
from app.tools.reputation.models import ReputationResult, Verdict

ABUSEIPDB_CHECK = "https://api.abuseipdb.com/api/v2/check"
VIRUSTOTAL_API = "https://www.virustotal.com/api/v3"
URLHAUS_API = "https://urlhaus-api.abuse.ch/v1"


class ReputationProvider(ABC):
    """Provider interface for async IP and URL/domain assessments."""

    def __init__(self, client: httpx.AsyncClient, key: SecretStr | None, timeout: float) -> None:
        self.client = client
        self._key = key.get_secret_value().strip() if key else ""
        self.timeout = timeout

    @property
    @abstractmethod
    def name(self) -> str:
        """Stable provider identifier."""

    @property
    def available(self) -> bool:
        """Whether authentication material is configured."""
        return bool(self._key)

    async def lookup_ip(self, ip: str) -> ReputationResult:
        """Return IP reputation if supported."""
        raise ToolFailure("unsupported_target")

    async def lookup_url(self, url: str) -> ReputationResult:
        """Return URL or domain reputation if supported."""
        raise ToolFailure("unsupported_target")


class _AbuseReport(BaseModel):
    categories: list[int] = Field(default_factory=list)


class _AbuseData(BaseModel):
    ipAddress: str
    abuseConfidenceScore: int = Field(ge=0, le=100)
    countryCode: str | None = None
    lastReportedAt: datetime | None = None
    reports: list[_AbuseReport] = Field(default_factory=list)


class _AbuseResponse(BaseModel):
    data: _AbuseData


class AbuseIPDB(ReputationProvider):
    """Check an IP address through AbuseIPDB API v2."""

    name = "abuseipdb"

    async def lookup_ip(self, ip: str) -> ReputationResult:
        payload = await request_json(
            self.client,
            "GET",
            ABUSEIPDB_CHECK,
            timeout=self.timeout,
            headers={"Key": self._key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": "90"},
        )
        data = _AbuseResponse.model_validate(payload).data
        score = data.abuseConfidenceScore
        verdict: Verdict = "malicious" if score >= 75 else "suspicious" if score else "clean"
        return ReputationResult(
            verdict=verdict,
            score=score,
            geo=data.countryCode,
            last_seen=data.lastReportedAt,
            categories=[
                str(code)
                for code in sorted(
                    {category for report in data.reports for category in report.categories}
                )
            ],
            raw_ref=f"abuseipdb:{ip}",
        )


class _VTStats(BaseModel):
    malicious: int = Field(ge=0)
    suspicious: int = Field(ge=0)
    harmless: int = Field(ge=0)
    undetected: int = Field(default=0, ge=0)


class _VTAttributes(BaseModel):
    last_analysis_stats: _VTStats
    last_analysis_date: int | None = None
    categories: dict[str, str] = Field(default_factory=dict)
    country: str | None = None
    asn: int | None = Field(default=None, ge=0)


class _VTData(BaseModel):
    id: str
    attributes: _VTAttributes


class _VTResponse(BaseModel):
    data: _VTData


class VirusTotal(ReputationProvider):
    """Read an existing VirusTotal report without submitting a scan."""

    name = "virustotal"

    async def lookup_ip(self, ip: str) -> ReputationResult:
        return await self._lookup("ip_addresses", ip)

    async def lookup_url(self, url: str) -> ReputationResult:
        if "://" not in url:
            return await self._lookup("domains", url)
        identifier = base64.urlsafe_b64encode(url.encode("utf-8")).decode().rstrip("=")
        return await self._lookup("urls", identifier)

    async def _lookup(self, collection: str, identifier: str) -> ReputationResult:
        payload = await request_json(
            self.client,
            "GET",
            f"{VIRUSTOTAL_API}/{collection}/{identifier}",
            timeout=self.timeout,
            headers={"x-apikey": self._key, "Accept": "application/json"},
        )
        item = _VTResponse.model_validate(payload).data
        attrs = item.attributes
        stats = attrs.last_analysis_stats
        total = stats.malicious + stats.suspicious + stats.harmless + stats.undetected
        if stats.malicious:
            verdict: Verdict = "malicious"
        elif stats.suspicious:
            verdict = "suspicious"
        else:
            verdict = "clean" if stats.harmless else "unknown"
        positive = stats.malicious + stats.suspicious
        score = max(1, round(100 * positive / total)) if positive else 0 if total else None
        return ReputationResult(
            verdict=verdict,
            score=score,
            categories=sorted(set(attrs.categories.values())),
            geo=attrs.country,
            asn=attrs.asn,
            last_seen=(
                datetime.fromtimestamp(attrs.last_analysis_date, UTC)
                if attrs.last_analysis_date is not None
                else None
            ),
            raw_ref=f"virustotal:{hashlib.sha256(item.id.encode()).hexdigest()}",
        )


class _URLhausEntry(BaseModel):
    id: int | None = None
    threat: str | None = None
    tags: list[str] | None = None
    date_added: str | None = None


class _URLhausResponse(_URLhausEntry):
    query_status: str
    urls: list[_URLhausEntry] | None = None


def _urlhaus_date(entry: _URLhausEntry) -> datetime | None:
    if not entry.date_added:
        return None
    value = datetime.fromisoformat(entry.date_added.removesuffix(" UTC"))
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value


class URLhaus(ReputationProvider):
    """Look up a URL or domain in the URLhaus Community API."""

    name = "urlhaus"

    async def lookup_url(self, url: str) -> ReputationResult:
        target = "url" if "://" in url else "host"
        payload = await request_json(
            self.client,
            "POST",
            f"{URLHAUS_API}/{target}/",
            timeout=self.timeout,
            headers={"Auth-Key": self._key, "Accept": "application/json"},
            form={target: url},
        )
        data = _URLhausResponse.model_validate(payload)
        if data.query_status in {"no_results", "no_result"}:
            raise ToolFailure("not_found")
        if data.query_status in {"invalid_url", "invalid_host"}:
            raise ToolFailure("invalid_input")
        if data.query_status != "ok":
            raise ToolFailure("invalid_response")
        entries = data.urls or [data]
        categories = {
            category
            for entry in entries
            for category in [entry.threat, *(entry.tags or [])]
            if category
        }
        dates = [date for entry in entries if (date := _urlhaus_date(entry)) is not None]
        item = entries[0]
        return ReputationResult(
            verdict="malicious",
            score=100,
            categories=sorted(categories),
            last_seen=max(dates, default=None),
            raw_ref=f"urlhaus:{item.id}" if item.id is not None else None,
        )
