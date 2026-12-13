"""Validate report semantics against its trace and optional ATT&CK index."""

from collections.abc import Set

from app.domain.enums import Severity, Verdict
from app.domain.schemas import TriageReport


def validate_report(
    report: TriageReport,
    valid_step_ids: Set[str],
    allowed_mitre_ids: Set[str] | None = None,
) -> TriageReport:
    """Return a semantically valid report or raise ValueError with the failing rule."""
    errors: list[str] = []
    if report.verdict == Verdict.BENIGN and report.severity in {Severity.CRITICAL, Severity.HIGH}:
        errors.append("A benign verdict cannot have critical or high severity")

    evidence_refs = {
        "iocs": [ioc.evidence_ref for ioc in report.iocs],
        "mitre": [mapping.evidence_ref for mapping in report.mitre],
    }
    for field, refs in evidence_refs.items():
        for index, ref in enumerate(refs):
            if ref not in valid_step_ids:
                errors.append(f"{field}[{index}].evidence_ref references an unknown trace step")

    if allowed_mitre_ids is not None:
        for index, mapping in enumerate(report.mitre):
            if mapping.technique_id not in allowed_mitre_ids:
                errors.append(
                    f"mitre[{index}].technique_id {mapping.technique_id} is not in the index"
                )

    priorities = [action.priority for action in report.recommended_actions]
    if priorities != sorted(set(priorities)):
        errors.append("Recommended action priorities must be unique and ascending")

    if errors:
        raise ValueError(". ".join(errors))
    return report
