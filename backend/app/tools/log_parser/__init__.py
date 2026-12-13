"""Deterministic log parsing and its LangChain tool entry point."""

import asyncio
import re

from langchain_core.tools import StructuredTool, tool

from app.domain.enums import LogFormat
from app.domain.schemas import ALERT_MAX_BYTES
from app.tools.executor import ToolPolicy, tool_executor
from app.tools.log_parser.formats import iter_records, parse_record
from app.tools.log_parser.iocs import extract_iocs
from app.tools.log_parser.models import NormalizedEvent, ParsedLogs, ParseLogsInput, ParseLogsResult

__all__ = ["ParseLogsInput", "ParseLogsResult", "parse_log_text", "parse_logs"]

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def parse_log_text(raw_text: str, format_hint: LogFormat | str | None = None) -> ParseLogsResult:
    """Parse a bounded UTF-8 prefix and return a result even for unrecognized records."""
    try:
        hint = LogFormat.AUTO if format_hint is None else LogFormat(format_hint)
        encoded = raw_text[:ALERT_MAX_BYTES].encode("utf-8", errors="replace")
        truncated = len(raw_text) > ALERT_MAX_BYTES or len(encoded) > ALERT_MAX_BYTES
        bounded = encoded[:ALERT_MAX_BYTES].decode("utf-8", errors="ignore")
        bounded = _CONTROL_CHARS.sub(" ", bounded)
        events = []
        for raw in iter_records(bounded, hint):
            try:
                events.append(parse_record(raw, hint))
            except (ValueError, RecursionError):
                events.append(NormalizedEvent(source=hint, event_type="unparsed", message=raw))

        iocs, internal = extract_iocs(events)
        notes = []
        if truncated:
            notes.append(f"Input truncated to {ALERT_MAX_BYTES} UTF-8 bytes")
        unparsed = sum(event.event_type == "unparsed" for event in events)
        if unparsed:
            notes.append(f"{unparsed} record(s) did not match a supported format")
        return ParseLogsResult(
            ok=True,
            provider="local",
            data=ParsedLogs(
                events=events,
                iocs=iocs,
                internal=internal,
                truncated=truncated,
                notes=notes,
            ),
        )
    except Exception:
        return ParseLogsResult(ok=False, provider="local", error="Could not parse log input")


@tool(args_schema=ParseLogsInput, response_format="content_and_artifact")
def parse_logs(raw_text: str, format_hint: LogFormat | None = None) -> tuple[str, ParseLogsResult]:
    """Normalize untrusted log text into events and IOCs with a typed result envelope."""
    result = tool_executor.execute_local(
        {"raw_text": raw_text, "format_hint": format_hint},
        ParseLogsInput,
        ParseLogsResult,
        lambda data: parse_log_text(data.raw_text, data.format_hint),
    )
    return result.model_dump_json(), result


async def _parse_logs_async(
    raw_text: str, format_hint: LogFormat | None = None
) -> tuple[str, ParseLogsResult]:
    async def parse(data: ParseLogsInput) -> ParseLogsResult:
        return await asyncio.to_thread(parse_log_text, data.raw_text, data.format_hint)

    response = await tool_executor.execute(
        {"raw_text": raw_text, "format_hint": format_hint},
        ParseLogsInput,
        ParseLogsResult,
        parse,
        provider="local",
        policy=ToolPolicy(attempts=1),
        use_breaker=False,
    )
    result = response.data or ParseLogsResult(ok=False, provider="local", error=response.error)
    return result.model_dump_json(), result


if isinstance(parse_logs, StructuredTool):
    parse_logs.coroutine = _parse_logs_async

parse_logs.handle_validation_error = ParseLogsResult(
    ok=False,
    provider="local",
    error="Invalid log parser input",
).model_dump_json()
