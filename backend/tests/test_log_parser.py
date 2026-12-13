import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from langchain_core.messages import ToolMessage

from app.domain.enums import LogFormat
from app.tools.log_parser import ParseLogsResult, parse_log_text, parse_logs


@pytest.mark.parametrize(
    ("raw", "source", "event_type", "host"),
    [
        (
            "Dec 13 06:43:01 bastion sshd[12]: Failed password for invalid user deploy "
            "from 203.0.113.8 port 50800 ssh2",
            "syslog",
            "ssh_failed_login",
            "bastion",
        ),
        (
            '<34>1 2026-12-13T06:43:02Z bastion sshd 17 - [example@1 key="value"] '
            "Accepted publickey for alice from 2001:db8::3 port 50800 ssh2",
            "syslog",
            "ssh_accepted_login",
            "bastion",
        ),
        (
            '198.51.100.7 - alice [13/Dec/2026:06:43:02 +0000] "GET /search HTTP/1.1" '
            '200 145 "-" "Mozilla/5.0"',
            "apache/nginx",
            "http_access",
            None,
        ),
        (
            '{"EventID":4688,"Computer":"win-test","TimeCreated":"2026-12-13T06:43:02Z",'
            '"ProviderName":"Microsoft-Windows-Security-Auditing","Message":"Process created"}',
            "windows_event",
            "4688",
            "win-test",
        ),
        (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n'
            "<System><EventID>4104</EventID><Computer>win-test</Computer>"
            '<TimeCreated SystemTime="2026-12-13T06:43:02Z"/></System>'
            '<EventData><Data Name="SubjectUserName">alice</Data></EventData></Event>',
            "windows_event",
            "4104",
            "win-test",
        ),
        (
            "Log Name: Security\nSource: Microsoft-Windows-Security-Auditing\n"
            "Date: 12/13/2026 6:43:02 AM\nEvent ID: 4688\nComputer: win-test\n"
            "Description:\nA new process has been created.\nNew Process Name: C:\\Temp\\test.exe",
            "windows_event",
            "4688",
            "win-test",
        ),
        (
            r"Dec 13 06:43:02 fw CEF:0|Example|Sensor|1|100|Example \| event|5|"
            r"src=192.0.2.5 dst=10.0.0.8 spt=34000 dpt=443 msg=field with spaces a\=b",
            "cef",
            "100",
            "fw",
        ),
        (
            '{"timestamp":"2026-12-13T06:43:02Z","host":"app","event_type":"connection"}',
            "json",
            "connection",
            "app",
        ),
    ],
)
def test_supported_formats(raw: str, source: str, event_type: str, host: str | None) -> None:
    result = parse_log_text(raw)
    assert result.data is not None
    (event,) = result.data.events
    assert (event.source, event.event_type, event.host) == (source, event_type, host)
    assert event.message
    assert event.fields


@pytest.mark.parametrize(
    ("hint", "raw"),
    [
        (LogFormat.SYSLOG, "Dec 77 nowhere"),
        (LogFormat.WEB_ACCESS, '192.0.2.5 - - [broken] "GET'),
        (LogFormat.WINDOWS_EVENT, "<Event><System"),
        (LogFormat.CEF, "CEF:0|partial"),
        (LogFormat.JSON, '{"dst":'),
    ],
)
def test_malformed_formats_fall_back_to_raw_event(hint: LogFormat, raw: str) -> None:
    for result in (parse_log_text(raw, hint), parse_log_text(raw)):
        assert result.ok
        assert result.data is not None
        assert result.data.events[0].event_type == "unparsed"
        assert result.data.events[0].message == raw


def test_format_hint_overrides_windows_json_detection() -> None:
    raw = '{"EventID": 4688, "Computer": "win-test"}'
    result = parse_log_text(raw, LogFormat.JSON)
    assert result.data is not None
    assert result.data.events[0].source == "json"


def test_mixed_lines_are_kept_in_order() -> None:
    result = parse_log_text('{"message":"first"}\n\nother text\n{"message":"last"}')
    assert result.data is not None
    assert [event.message for event in result.data.events] == ["first", "other text", "last"]


def test_iocs_are_normalized_classified_and_deduplicated() -> None:
    md5, sha1, sha256 = "a" * 32, "b" * 40, "c" * 64
    raw = json.dumps(
        {
            "message": (
                "hxxps://Login.Example[.]test:8443/path 8[.]8[.]8[.]8 8.8.8.8 "
                "2606:4700:4700::1111 ::1 224.0.0.1 100.64.0.1 203.0.113.8 "
                "2001:db8::1 ::ffff:10.0.0.1 10.0.0.1 "
                f"{md5.upper()} {sha1} {sha256}"
            ),
            "nested": {"username": "alice", "process_name": r"C:\Temp\tool.exe", "dst_port": 443},
        }
    )
    result = parse_log_text(raw)
    assert result.model_dump_json() == parse_log_text(raw).model_dump_json()
    assert result.data is not None
    public = {(ioc.type, ioc.refanged): ioc for ioc in result.data.iocs}
    internal = {ioc.refanged for ioc in result.data.internal}
    assert {value for kind, value in public if kind == "ip"} == {"8.8.8.8", "2606:4700:4700::1111"}
    assert {"::1", "224.0.0.1", "100.64.0.1", "203.0.113.8", "2001:db8::1", "10.0.0.1"} <= internal
    assert public["ip", "8.8.8.8"].defanged == "8[.]8[.]8[.]8"
    assert public["url", "https://login.example.test:8443/path"].defanged == (
        "hxxps://login[.]example[.]test:8443/path"
    )
    assert set(public) >= {
        ("domain", "login.example.test"),
        ("hash", md5),
        ("hash", sha1),
        ("hash", sha256),
        ("port", "8443"),
        ("port", "443"),
        ("user", "alice"),
        ("process", r"C:\Temp\tool.exe"),
    }
    assert [public["hash", value].hash_algorithm for value in (md5, sha1, sha256)] == [
        "md5",
        "sha1",
        "sha256",
    ]
    assert list(public) == sorted(public)


def test_truncation_respects_utf8_and_keeps_binary_text_serializable() -> None:
    result = parse_log_text("\x00\ud800" + "界" * 100_000)
    assert result.data is not None
    assert result.data.truncated
    assert result.data.notes
    message = result.data.events[0].message
    assert len(message.encode()) <= 20_480
    assert "\x00" not in message
    assert result.model_dump_json()


def test_langchain_tool_returns_schema_valid_envelopes() -> None:
    for payload in ({"raw_text": "a log"}, {"raw_text": "x" * 100_000}, {}, {"raw_text": 1}):
        response = ParseLogsResult.model_validate_json(parse_logs.invoke(payload))
        assert response.ok is isinstance(payload.get("raw_text"), str)
    assert "raw_text" in parse_logs.get_input_schema().model_json_schema()["properties"]


@settings(max_examples=120, derandomize=True, database=None)
@given(raw=st.text(), hint=st.sampled_from([None, *LogFormat]))
def test_fuzz_arbitrary_text_never_raises(raw: str, hint: LogFormat | None) -> None:
    result = ParseLogsResult.model_validate_json(parse_log_text(raw, hint).model_dump_json())
    assert result.ok and result.data is not None
    response = parse_logs.invoke({"raw_text": raw, "format_hint": hint})
    assert ParseLogsResult.model_validate_json(response) == result


def test_plain_cef_unescapes_header_and_extension() -> None:
    raw = r"CEF:0|Example|Sensor|1|100|escaped \| title|5|suser=alice msg=field a\=b"
    result = parse_log_text(raw, LogFormat.CEF)
    assert result.data is not None
    (event,) = result.data.events
    assert event.fields["name"] == "escaped | title"
    assert event.message == "field a=b"
    assert any(ioc.type == "user" and ioc.refanged == "alice" for ioc in result.data.iocs)


def test_windows_event_data_from_nested_json_is_used_for_iocs() -> None:
    raw = json.dumps(
        {
            "Event": {
                "System": {"EventID": {"#text": 4688}, "Computer": "pc"},
                "EventData": {"Data": [{"@Name": "SubjectUserName", "#text": "alice"}]},
            },
        }
    )
    result = parse_log_text(raw)
    assert result.data is not None
    assert result.data.events[0].event_type == "4688"
    assert result.data.events[0].host == "pc"
    assert any(ioc.type == "user" and ioc.refanged == "alice" for ioc in result.data.iocs)


def test_json_lines_can_contain_non_object_values() -> None:
    result = parse_log_text('[{"dst_ip":"203.0.113.8"}]\nnull')
    assert result.data is not None
    assert [event.source for event in result.data.events] == [LogFormat.JSON, LogFormat.JSON]
    assert [ioc.refanged for ioc in result.data.internal] == ["203.0.113.8"]


def test_incomplete_windows_xml_does_not_consume_next_record() -> None:
    result = parse_log_text('<Event>\n<System>\n{"message":"next"}')
    assert result.data is not None
    assert result.data.events[-1].message == "next"


def test_generic_json_event_id_is_not_a_windows_signature() -> None:
    result = parse_log_text('{"event_id": 12, "event_type": "http.request", "host": "proxy"}')
    assert result.data is not None
    assert result.data.events[0].source == LogFormat.JSON
    assert result.data.events[0].event_type == "http.request"


def test_langchain_tool_call_returns_json_in_tool_message() -> None:
    for args in ({"raw_text": "event"}, {"raw_text": b"\xff"}):
        message = parse_logs.invoke(
            {"type": "tool_call", "name": "parse_logs", "id": "test-call", "args": args}
        )
        assert isinstance(message, ToolMessage)
        assert message.tool_call_id == "test-call"
        envelope = ParseLogsResult.model_validate_json(message.content)
        assert envelope.ok is isinstance(args["raw_text"], str)
        if envelope.ok:
            assert message.artifact == envelope


@pytest.mark.asyncio
async def test_async_parser_preserves_the_phase_one_envelope() -> None:
    raw = "Dec 13 06:43:01 bastion sshd: Failed password for alice from 192.0.2.5 port 443"
    result = await parse_logs.ainvoke({"raw_text": raw})
    assert ParseLogsResult.model_validate_json(result) == parse_log_text(raw)
