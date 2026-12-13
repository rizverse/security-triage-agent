"""Inputs and normalized results for passive reputation lookup."""

from datetime import datetime
from typing import Literal

from pydantic import Field, field_validator

from app.domain.schemas import DomainModel, ToolResult
from app.tools.reputation.validation import normalize_ip, normalize_url

type Verdict = Literal["malicious", "suspicious", "clean", "unknown", "internal"]


class IPInput(DomainModel):
    """An IPv4 or IPv6 address, optionally defanged."""

    ip: str = Field(max_length=128)

    @field_validator("ip")
    @classmethod
    def normalize(cls, value: str) -> str:
        """Validate and canonicalize an IP address."""
        return normalize_ip(value)


class URLInput(DomainModel):
    """A public HTTP(S) URL or domain, optionally defanged."""

    url: str = Field(max_length=4096)

    @field_validator("url")
    @classmethod
    def normalize(cls, value: str) -> str:
        """Validate the target locally without resolving or fetching it."""
        return normalize_url(value)


class ReputationResult(DomainModel):
    """A provider's normalized assessment and optional metadata."""

    verdict: Verdict
    score: int | None = Field(default=None, ge=0, le=100)
    categories: list[str] = Field(default_factory=list)
    last_seen: datetime | None = None
    geo: str | None = None
    asn: int | None = Field(default=None, ge=0)
    raw_ref: str | None = None
    fallback_reason: str | None = None


class ReputationEnvelope(ToolResult[ReputationResult]):
    """Validated reputation tool response."""
