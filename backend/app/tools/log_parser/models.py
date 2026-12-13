"""Input and output contracts for the log parser."""

from typing import Literal

from pydantic import Field, JsonValue

from app.domain.enums import LogFormat
from app.domain.schemas import DomainModel, ToolResult

type IndicatorType = Literal["ip", "domain", "url", "hash", "user", "process", "port"]
type HashAlgorithm = Literal["md5", "sha1", "sha256"]


class ParseLogsInput(DomainModel):
    """Raw log text and an optional format override."""

    raw_text: str = Field(description="Raw log text. Oversized input is truncated.")
    format_hint: LogFormat | None = None


class NormalizedEvent(DomainModel):
    """A log record with a normalized source and preserved source fields."""

    timestamp: str | None = None
    host: str | None = None
    source: LogFormat
    event_type: str
    message: str
    fields: dict[str, JsonValue] = Field(default_factory=dict)


class ExtractedIOC(DomainModel):
    """Canonical indicator paired with its display form."""

    type: IndicatorType
    refanged: str
    defanged: str
    hash_algorithm: HashAlgorithm | None = None


class ParsedLogs(DomainModel):
    """Log events and indicator lists derived from a bounded input."""

    events: list[NormalizedEvent]
    iocs: list[ExtractedIOC]
    internal: list[ExtractedIOC]
    truncated: bool
    notes: list[str]


class ParseLogsResult(ToolResult[ParsedLogs]):
    """Typed envelope returned by the parser."""
