from typing import Any

import pytest
from pydantic import ValidationError

from app.domain.enums import AlertSource
from app.domain.schemas import Alert, TraceStep, TriageReport
from app.domain.validators import validate_report


def report_payload() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "alert_id": "test-alert",
        "status": "complete",
        "verdict": "malicious",
        "severity": "high",
        "confidence": 1,
        "summary": "Example",
        "root_cause_hypothesis": "Example hypothesis",
        "iocs": [
            {"type": "ip", "value": "203.0.113.1", "reputation": "unknown", "evidence_ref": "s1"}
        ],
        "mitre": [
            {
                "technique_id": "T1110.001",
                "name": "Password Guessing",
                "tactic": "Credential Access",
                "rationale": "Repeated failed logins",
                "evidence_ref": "s2",
            }
        ],
        "timeline": [{"ts": None, "event": "Observed login"}],
        "recommended_actions": [
            {"priority": 1, "action": "Review", "rationale": "Confirm the context"},
            {"priority": 2, "action": "Document", "rationale": "Preserve context"},
        ],
        "limitations": [],
        "meta": {
            "trace_id": "b0fb64f8-9783-4650-b66c-63e8623b0b9d",
            "model": "test",
            "cache": "miss",
            "total_tokens": 0,
            "cost_usd": 0,
            "duration_ms": 0,
        },
    }


@pytest.mark.parametrize("text", ["", " \t\n", "é" * 10_241, "\ud800"])
def test_reject_invalid_alert_text(text: str) -> None:
    with pytest.raises(ValidationError, match="raw_text"):
        Alert(source=AlertSource.MANUAL, raw_text=text)


def test_alert_accepts_exact_byte_limit() -> None:
    assert Alert(source=AlertSource.MANUAL, raw_text="é" * 10_240).id is None


@pytest.mark.parametrize(
    ("field", "value"), [("confidence", -0.01), ("confidence", 1.01), ("summary", "x" * 601)]
)
def test_report_limits(field: str, value: object) -> None:
    with pytest.raises(ValidationError, match=field):
        TriageReport.model_validate(report_payload() | {field: value})


@pytest.mark.parametrize("severity", ["medium", "low", "info"])
def test_allowed_benign_severity(severity: str) -> None:
    report = TriageReport.model_validate(
        report_payload() | {"verdict": "benign", "severity": severity, "confidence": 0}
    )
    assert validate_report(report, {"s1", "s2"}, {"T1110.001"}) is report


@pytest.mark.parametrize("severity", ["critical", "high"])
def test_reject_benign_high_severity(severity: str) -> None:
    report = TriageReport.model_validate(
        report_payload() | {"verdict": "benign", "severity": severity}
    )
    with pytest.raises(ValueError, match="benign"):
        validate_report(report, {"s1", "s2"})


@pytest.mark.parametrize("valid_ids", [{"s1"}, {"s2"}, set()])
def test_reject_unknown_evidence_refs(valid_ids: set[str]) -> None:
    with pytest.raises(ValueError, match="evidence_ref"):
        validate_report(TriageReport.model_validate(report_payload()), valid_ids)


@pytest.mark.parametrize("technique_id", ["t1110", "T111", "T1110.01", "T1110.1234", "T1110\n"])
def test_reject_malformed_mitre_ids(technique_id: str) -> None:
    payload = report_payload()
    payload["mitre"][0]["technique_id"] = technique_id
    with pytest.raises(ValidationError, match="technique_id"):
        TriageReport.model_validate(payload)


def test_mitre_membership_is_optional_and_base_ids_are_valid() -> None:
    payload = report_payload()
    payload["mitre"][0]["technique_id"] = "T1110"
    report = TriageReport.model_validate(payload)

    assert validate_report(report, {"s1", "s2"}) is report
    assert validate_report(report, {"s1", "s2"}, {"T1110"}) is report
    with pytest.raises(ValueError, match="T1110"):
        validate_report(report, {"s1", "s2"}, set())


@pytest.mark.parametrize("priority", [2, 3])
def test_reject_duplicate_or_out_of_order_priorities(priority: int) -> None:
    payload = report_payload()
    payload["recommended_actions"][0]["priority"] = priority
    with pytest.raises(ValueError, match="priorities"):
        validate_report(TriageReport.model_validate(payload), {"s1", "s2"})


def test_trace_step_serialization_preserves_type_and_parent() -> None:
    step = TraceStep.model_validate(
        {
            "step_id": "s2",
            "parent_id": "s1",
            "type": "tool",
            "name": "parse_logs",
            "started_at": "2026-12-13T06:45:12Z",
            "duration_ms": 1,
            "status": "success",
            "inputs": {"format_hint": "auto"},
        }
    )
    assert step.model_dump(mode="json")["type"] == "tool"
    assert step.parent_id == "s1"
