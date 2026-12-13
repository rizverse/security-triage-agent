"""Detectors and normalizers for supported log record formats."""

import json
import re
from collections.abc import Iterator
from datetime import datetime
from typing import cast
from xml.etree import ElementTree

from pydantic import JsonValue

from app.domain.enums import LogFormat
from app.tools.log_parser.models import NormalizedEvent

_LEGACY_SYSLOG = re.compile(
    r"^(?:<(?P<priority>[0-9]{1,3})>)?"
    r"(?P<timestamp>[A-Z][a-z]{2}\s+[0-9]{1,2}\s+[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"|[0-9]{4}-[0-9]{2}-[0-9]{2}T\S+)\s+"
    r"(?P<host>\S+)\s+(?P<program>[^\s:\[]+)(?:\[(?P<pid>[0-9]+)\])?:\s*(?P<message>.*)$"
)
_RFC5424 = re.compile(
    r"^<(?P<priority>[0-9]{1,3})>[1-9][0-9]* "
    r"(?P<timestamp>\S+) (?P<host>\S+) (?P<program>\S+) (?P<pid>\S+) (?P<msgid>\S+) "
    r"(?P<structured_data>-|(?:\[(?:\\.|[^\\\]])*\])+)(?: (?P<message>.*))?$"
)
_SSH = re.compile(
    r"^(?P<outcome>Failed|Accepted)\s+(?P<method>\S+)\s+for\s+"
    r"(?:invalid user\s+)?(?P<username>\S+)\s+from\s+(?P<src_ip>\S+)"
    r"\s+port\s+(?P<src_port>[0-9]{1,5})(?![0-9])",
)
_WEB = re.compile(
    r"^(?P<client_ip>\S+) \S+ (?P<username>\S+) \[(?P<timestamp>[^\]]+)\]\s+"
    r'"(?P<request>(?:\\.|[^"\\])*)"\s+(?P<status>[0-9]{3})\s+(?P<bytes>[0-9]+|-)'
    r'(?:\s+"(?P<referer>(?:\\.|[^"\\])*)"\s+"(?P<user_agent>(?:\\.|[^"\\])*)")?$'
)
_CEF_FIELD = re.compile(r"(?:\\.|[^|\\])*\|")
_CEF_EXTENSION_KEY = re.compile(r"(?<!\S)([A-Za-z][A-Za-z0-9_.-]*)=")
_CEF_ESCAPES = {"\\": "\\", "=": "=", "|": "|", "n": "\n", "r": "\r"}
_WIN_XML_START = re.compile(r"^(?:<\?xml[^>]*>\s*)?<(?:[\w.-]+:)?Event(?:\s|>)")
_WIN_XML_END = re.compile(r"</(?:[\w.-]+:)?Event\s*>")
_WIN_TEXT_START = re.compile(r"^Log Name:", re.IGNORECASE)
_WIN_TEXT_ID = re.compile(r"^Event ?ID:", re.IGNORECASE)
_WEB_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_WIN_TEXT_FIELD = re.compile(r"^([A-Za-z][A-Za-z0-9 _.-]{0,63}):[ \t]*(.*)$", re.MULTILINE)


def iter_records(text: str, hint: LogFormat) -> Iterator[str]:
    """Yield line records and coalesce multiline Windows event records."""
    if hint not in {LogFormat.AUTO, LogFormat.WINDOWS_EVENT}:
        yield from (line for line in text.splitlines() if line.strip())
        return

    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        stripped = line.lstrip()
        if not stripped:
            continue

        if stripped.startswith("<?xml") and index < len(lines):
            if _WIN_XML_START.match(lines[index].lstrip()):
                line += "\n" + lines[index]
                index += 1
                stripped = line.lstrip()

        if _WIN_XML_START.match(stripped):
            parts = [line]
            while not _WIN_XML_END.search(parts[-1]) and index < len(lines):
                if _WIN_XML_START.match(lines[index].lstrip()):
                    break
                parts.append(lines[index])
                index += 1
            if _WIN_XML_END.search(parts[-1]):
                yield "\n".join(parts)
            else:
                yield from (part for part in parts if part.strip())
        elif (
            _WIN_TEXT_START.match(stripped)
            or _WIN_TEXT_ID.match(stripped)
            or (hint == LogFormat.WINDOWS_EVENT and _WIN_TEXT_FIELD.match(stripped))
        ):
            parts = [line]
            while index < len(lines) and not _starts_record(lines[index].lstrip()):
                parts.append(lines[index])
                index += 1
            yield "\n".join(parts).rstrip("\n")
        else:
            yield line


def _starts_record(line: str) -> bool:
    return bool(
        line.startswith(("{", "CEF:", "<?xml"))
        or _WIN_XML_START.match(line)
        or _WIN_TEXT_START.match(line)
        or _LEGACY_SYSLOG.match(line)
        or _RFC5424.match(line)
        or _WEB.match(line)
    )


def _present(value: str | None) -> str | None:
    return None if value == "-" else value


def _first_text(fields: dict[str, JsonValue], *names: str) -> str | None:
    for name in names:
        value = fields.get(name)
        if isinstance(value, str) and value:
            return value
        if type(value) is int:
            return str(value)
    return None


def _as_json_fields(line: str) -> dict[str, JsonValue] | None:
    try:
        value = json.loads(line)
        # Reject non-finite numbers and escaped lone surrogates before returning JSON.
        json.dumps(value, allow_nan=False, ensure_ascii=False).encode("utf-8")
    except (ValueError, RecursionError):
        return None
    if isinstance(value, dict):
        return cast(dict[str, JsonValue], value)
    return {"data": value}


def _json_event(raw: str, fields: dict[str, JsonValue]) -> NormalizedEvent:
    return NormalizedEvent(
        timestamp=_first_text(fields, "timestamp", "@timestamp", "ts", "time"),
        host=_first_text(fields, "host", "hostname"),
        source=LogFormat.JSON,
        event_type=_first_text(fields, "event_type", "event", "type", "action") or "json_event",
        message=_first_text(fields, "message", "msg") or raw,
        fields=fields,
    )


def _syslog_event(match: re.Match[str]) -> NormalizedEvent:
    values = match.groupdict()
    timestamp = _present(values.pop("timestamp"))
    host = _present(values.pop("host"))
    message = values.pop("message") or ""
    fields: dict[str, JsonValue] = {
        key: value for key, value in values.items() if value not in {None, "-"}
    }
    event_type = "syslog_message"

    if values.get("program") == "sshd" and (login := _SSH.match(message)):
        outcome = login["outcome"].lower()
        event_type = f"ssh_{outcome}_login"
        fields.update(
            username=login["username"],
            src_ip=login["src_ip"],
            src_port=int(login["src_port"]),
            method=login["method"],
        )

    return NormalizedEvent(
        timestamp=timestamp,
        host=host,
        source=LogFormat.SYSLOG,
        event_type=event_type,
        message=message,
        fields=fields,
    )


def _web_event(match: re.Match[str]) -> NormalizedEvent | None:
    try:
        day, month, rest = match["timestamp"].split("/", maxsplit=2)
        month_number = _WEB_MONTHS.index(month) + 1
        timestamp = datetime.strptime(
            f"{day}/{month_number:02d}/{rest}", "%d/%m/%Y:%H:%M:%S %z"
        ).isoformat()
    except ValueError:
        return None

    fields: dict[str, JsonValue] = {
        key: value
        for key, value in match.groupdict().items()
        if value not in {None, "-"} and key != "timestamp"
    }
    fields["status"] = int(match["status"])
    if match["bytes"] != "-":
        fields["bytes"] = int(match["bytes"])
    request = match["request"].split()
    if len(request) == 3:
        fields.update(method=request[0], target=request[1], protocol=request[2])

    return NormalizedEvent(
        timestamp=timestamp,
        source=LogFormat.WEB_ACCESS,
        event_type="http_access",
        message=match["request"],
        fields=fields,
    )


def _cef_unescape(value: str) -> str:
    return re.sub(r"\\([\\=|nr])", lambda match: _CEF_ESCAPES[match[1]], value)


def _cef_event(body: str, syslog: re.Match[str] | None) -> NormalizedEvent | None:
    values = []
    offset = len("CEF:")
    for _ in range(7):
        if (field := _CEF_FIELD.match(body, offset)) is None:
            return None
        values.append(_cef_unescape(field[0][:-1]))
        offset = field.end()

    names = ("version", "vendor", "product", "device_version", "signature_id", "name", "severity")
    fields: dict[str, JsonValue] = dict(zip(names, values, strict=True))
    extension = body[offset:]
    keys = list(_CEF_EXTENSION_KEY.finditer(extension))
    for index, key in enumerate(keys):
        end = keys[index + 1].start() if index + 1 < len(keys) else len(extension)
        fields[key[1]] = _cef_unescape(extension[key.end() : end].strip())

    return NormalizedEvent(
        timestamp=_present(syslog["timestamp"]) if syslog else _first_text(fields, "rt"),
        host=(_present(syslog["host"]) if syslog else None)
        or _first_text(fields, "dhost", "shost"),
        source=LogFormat.CEF,
        event_type=values[4] or "cef_event",
        message=_first_text(fields, "msg") or values[5],
        fields=fields,
    )


def _xml_fields(raw: str) -> dict[str, JsonValue]:
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", raw, re.IGNORECASE):
        return {}
    try:
        root = ElementTree.fromstring(raw)
    except (ElementTree.ParseError, ValueError):
        return {}

    if root.tag.rsplit("}", 1)[-1] != "Event":
        return {}
    fields: dict[str, JsonValue] = {}
    for element in root.iter():
        name = element.tag.rsplit("}", 1)[-1]
        if name == "TimeCreated":
            fields[name] = element.get("SystemTime")
        elif name == "Provider":
            fields[name] = element.get("Name")
        elif element.text and element.text.strip() and len(element) == 0:
            fields[element.get("Name", name)] = element.text.strip()
    return fields


def _windows_event(raw: str, obj: dict[str, JsonValue] | None) -> NormalizedEvent | None:
    if obj is not None:
        wrapper = obj.get("Event")
        fields = obj | wrapper if isinstance(wrapper, dict) else obj
        system = fields.get("System")
        if isinstance(system, dict):
            fields = fields | system

        event_data = fields.get("EventData")
        if isinstance(event_data, dict) and isinstance(data := event_data.get("Data"), list):
            named_data: dict[str, JsonValue] = {}
            for item in data:
                if isinstance(item, dict) and isinstance(name := item.get("@Name"), str):
                    named_data[name] = item.get("#text")
            fields = fields | named_data
    elif _WIN_XML_START.match(raw.lstrip()):
        fields = _xml_fields(raw)
    else:
        fields = {match[1].lower(): match[2].strip() for match in _WIN_TEXT_FIELD.finditer(raw)}
        if description := re.search(r"^Description:[ \t]*(.*)", raw, re.MULTILINE | re.S):
            fields["description"] = description[1].strip()

    event_type = _first_text(fields, "EventID", "EventId", "event_id", "event id", "eventid")
    if event_type is None and isinstance(event_id := fields.get("EventID"), dict):
        event_type = _first_text(event_id, "#text")
    if event_type is None:
        return None

    timestamp = _first_text(
        fields, "TimeCreated", "time_created", "timestamp", "@timestamp", "date"
    )
    time_created = fields.get("TimeCreated")
    if timestamp is None and isinstance(time_created, dict):
        timestamp = _first_text(time_created, "SystemTime", "@SystemTime")
    return NormalizedEvent(
        timestamp=timestamp,
        host=_first_text(fields, "Computer", "computer", "hostname", "host"),
        source=LogFormat.WINDOWS_EVENT,
        event_type=event_type,
        message=_first_text(fields, "Message", "message", "description", "RenderedDescription")
        or raw,
        fields=fields,
    )


def parse_record(raw: str, hint: LogFormat) -> NormalizedEvent:
    """Normalize a record using its format hint or detectors, preserving raw fallbacks."""
    automatic = hint == LogFormat.AUTO
    syslog = (
        (_RFC5424.match(raw) or _LEGACY_SYSLOG.match(raw))
        if automatic
        or hint
        in {
            LogFormat.CEF,
            LogFormat.SYSLOG,
        }
        else None
    )
    body = (syslog["message"] or "") if syslog else raw.lstrip()
    if syslog and syslog["program"] == "CEF" and not body.startswith("CEF:"):
        body = f"CEF:{body}"

    if (automatic or hint == LogFormat.CEF) and body.startswith("CEF:"):
        if cef := _cef_event(body, syslog):
            return cef
    if (automatic or hint == LogFormat.SYSLOG) and syslog:
        return _syslog_event(syslog)
    if automatic or hint == LogFormat.WEB_ACCESS:
        if (web := _WEB.match(raw)) and (event := _web_event(web)):
            return event

    obj = (
        _as_json_fields(raw)
        if automatic or hint in {LogFormat.JSON, LogFormat.WINDOWS_EVENT}
        else None
    )
    stripped = raw.lstrip()
    is_windows_text = (
        _WIN_TEXT_START.match(stripped)
        or _WIN_TEXT_ID.match(stripped)
        or _WIN_XML_START.match(stripped)
    )
    is_windows_json = obj is not None and (
        any(key in obj for key in ("EventID", "EventId", "System", "Event"))
        or ("event_id" in obj and any(key in obj for key in ("TimeCreated", "ProviderName")))
    )
    if hint == LogFormat.WINDOWS_EVENT or (automatic and (is_windows_json or is_windows_text)):
        if windows := _windows_event(raw, obj):
            return windows
    if (automatic or hint == LogFormat.JSON) and obj is not None:
        return _json_event(raw, obj)

    return NormalizedEvent(source=hint, event_type="unparsed", message=raw)
