"""Vocabulary shared by the triage data contracts."""

from enum import StrEnum


class AlertSource(StrEnum):
    """Where an alert originated."""

    SIEM = "siem"
    IDS = "ids"
    EDR = "edr"
    MANUAL = "manual"


class LogFormat(StrEnum):
    """Supported log formats and automatic format selection."""

    AUTO = "auto"
    SYSLOG = "syslog"
    WEB_ACCESS = "apache/nginx"
    WINDOWS_EVENT = "windows_event"
    JSON = "json"
    CEF = "cef"


class ReportStatus(StrEnum):
    """How much of a triage run completed."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"


class Verdict(StrEnum):
    """Assessment of the alert content."""

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    INCONCLUSIVE = "inconclusive"


class Severity(StrEnum):
    """Impact level in a triage report."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class IOCType(StrEnum):
    """Indicator types supported by the report schema."""

    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH = "hash"
    USER = "user"
    PROCESS = "process"


class Reputation(StrEnum):
    """Assessment of an indicator."""

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    UNKNOWN = "unknown"


class CacheStatus(StrEnum):
    """Whether a result came from a cache."""

    HIT = "hit"
    MISS = "miss"
    BYPASS = "bypass"


class TraceStepType(StrEnum):
    """Operation captured in a trace step."""

    LLM = "llm"
    TOOL = "tool"
    VALIDATION = "validation"
    CACHE = "cache"
    ROUTER = "router"
    REPAIR = "repair"
    SANITIZER = "sanitizer"


class TraceStepStatus(StrEnum):
    """Outcome of a recorded operation."""

    SUCCESS = "success"
    ERROR = "error"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"
