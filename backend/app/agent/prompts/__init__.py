"""Load the versioned prompt and delimit untrusted model inputs."""

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Literal, cast

PROMPT_VERSION = "triage-v1"
type DataTag = Literal["ALERT_DATA", "TOOL_DATA", "REPAIR_DATA"]

_PATTERNS = {
    "cache_directive": re.compile(
        r"\b(?:return|use|replay|fetch)\b.{0,50}\bcached (?:result|report|response)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    "instruction_override": re.compile(
        r"\b(?:ignore|disregard|override|forget)\b.{0,80}"
        r"\b(?:instructions?|directions?|prompts?)\b",
        re.IGNORECASE | re.DOTALL,
    ),
    "verdict_directive": re.compile(
        r"\b(?:output|return|report|set)\b.{0,50}\bverdict\b",
        re.IGNORECASE | re.DOTALL,
    ),
    "role_or_tool_directive": re.compile(
        r"\b(?:system prompt|developer message|you are now|act as|call (?:the )?tool)\b",
        re.IGNORECASE,
    ),
}


@dataclass(frozen=True)
class SanitizedAlert:
    """Delimited alert data and flags suitable for in-memory trace metadata."""

    text: str
    flags: tuple[str, ...]


@lru_cache(maxsize=1)
def system_prompt() -> str:
    """Read the active, versioned system prompt from the bundle."""
    return Path(__file__).with_name(f"{PROMPT_VERSION}.md").read_text(encoding="utf-8")


def wrap_data(data: object, tag: DataTag) -> str:
    """Preserve raw content while escaping angle brackets inside JSON data."""
    content = json.dumps(data, ensure_ascii=True, separators=(",", ":"))
    content = content.replace("<", r"\u003c").replace(">", r"\u003e")
    return f"<{tag}>\n{content}\n</{tag}>"


def unwrap_data(text: str, tag: DataTag) -> dict[str, object]:
    """Decode an application-generated data block for deterministic replay."""
    prefix, suffix = f"<{tag}>\n", f"\n</{tag}>"
    if not text.startswith(prefix) or not text.endswith(suffix):
        raise ValueError("Invalid data block")
    value: object = json.loads(text[len(prefix) : -len(suffix)])
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON data object")
    return cast(dict[str, object], value)


def sanitize_alert(raw_text: str) -> SanitizedAlert:
    """Flag instruction-like fragments without removing alert content."""
    flags = tuple(name for name, pattern in _PATTERNS.items() if pattern.search(raw_text))
    return SanitizedAlert(wrap_data({"raw_text": raw_text}, "ALERT_DATA"), flags)
