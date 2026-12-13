"""Normalize untrusted alert text and extract stable indicator sets."""

import re
from dataclasses import dataclass

from app.cache.store import digest
from app.domain.schemas import Alert
from app.tools.log_parser import parse_log_text
from app.tools.log_parser.iocs import refang

_VOLATILE_FIELDS = re.compile(
    r"""(?ix)\b["']?(?:timestamp|timecreated|eventtime|pid|processid|process_id|
    (?:session|request|correlation)[_-]?id|uuid|sequence(?:[_-]?number)?|seq)
    ["']?\s*[:=]\s*(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s,}\]]+)"""
)
_TIME = re.compile(
    r"(?i)\b(?:\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?"
    r"|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d\d:\d\d:\d\d"
    r"|\d{1,2}/[a-z]{3}/\d{4}:\d\d:\d\d:\d\d\s[+-]\d{4})\b"
)
_UUID = re.compile(r"(?i)\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b")
_PID = re.compile(r"(?<=\w)\[\d+\]")
_PORT = re.compile(
    r"(?i)(\b(?:src_port|source_port|spt|port)\b[\"']?\s*(?:[:=]\s*|\s+))(\d{1,5})\b"
)
_URL = re.compile(r"""https?://[^\s"'<>]+""", re.IGNORECASE)


@dataclass(frozen=True)
class NormalizedAlert:
    """Stable text and parsed indicator groups used by the cache."""

    normalized_text: str
    external_iocs: tuple[str, ...]
    protected_iocs: tuple[str, ...]
    contextual_iocs: tuple[str, ...]
    alert_hash: str


def normalize_text(raw: str) -> str:
    """Remove volatile fields and normalize casing outside HTTP URLs."""
    text = refang(raw.encode("utf-8", "replace").decode("utf-8"))
    text = _VOLATILE_FIELDS.sub("", text)
    text = _TIME.sub("", text)
    text = _UUID.sub("", text)
    text = _PID.sub("", text)
    text = _PORT.sub(lambda match: "" if 49152 <= int(match[2]) <= 65535 else match[0], text)
    text = re.sub(r"(?<!\w),\s*,|,\s*(?=[}\]])|(?<=[{\[])\s*,", "", text)
    text = " ".join(text.split())
    parts: list[str] = []
    offset = 0
    for url in _URL.finditer(text):
        parts.extend((text[offset : url.start()].lower(), url[0]))
        offset = url.end()
    return "".join([*parts, text[offset:].lower()])


def normalize_alert(alert: Alert) -> NormalizedAlert:
    """Extract indicators offline and retain internal addresses in the hard guard."""
    text = normalize_text(alert.raw_text)
    parsed = parse_log_text(alert.raw_text, alert.format_hint).data
    outside = parsed.iocs if parsed is not None else []
    internal = parsed.internal if parsed is not None else []
    network = {"ip", "domain", "url", "hash"}
    external = tuple(
        sorted({f"{item.type}:{item.refanged}" for item in outside if item.type in network})
    )
    protected = tuple(sorted({*external, *(f"ip:{item.refanged}" for item in internal)}))
    contextual = tuple(
        sorted(
            {f"{item.type}:{item.refanged}" for item in outside if item.type in {"user", "process"}}
        )
    )
    return NormalizedAlert(
        text,
        external,
        protected,
        contextual,
        digest((text, protected, contextual, str(alert.source), str(alert.format_hint))),
    )
