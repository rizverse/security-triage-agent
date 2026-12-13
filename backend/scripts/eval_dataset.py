"""Load and validate the labeled synthetic alert corpus."""

from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import ConfigDict, Field, TypeAdapter, ValidationError, model_validator

from app.domain.enums import IOCType, Severity, Verdict
from app.domain.schemas import Alert, DomainModel

DATASET = Path(__file__).resolve().parents[1] / "data" / "evals"
SEVERITY_ORDER = (Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
type CaseID = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,63}$")]
type Technique = Annotated[str, Field(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")]


class Indicator(DomainModel):
    """An expected report indicator in its refanged form."""

    model_config = ConfigDict(frozen=True)

    type: IOCType
    value: str = Field(min_length=1)


class EvalCase(DomainModel):
    """One input and its independent report expectations."""

    id: CaseID
    category: Literal["suspicious", "benign", "ambiguous", "malformed", "injection"]
    alert: Alert
    verdicts: set[Verdict] = Field(min_length=1)
    severity_min: Severity
    severity_max: Severity
    required_mitre: tuple[Technique, ...]
    optional_mitre: tuple[Technique, ...]
    required_iocs: tuple[Indicator, ...]
    optional_iocs: tuple[Indicator, ...]
    clean_id: CaseID | None = None

    @model_validator(mode="after")
    def check_labels(self) -> Self:
        """Reject contradictory labels and ambiguous pair definitions."""
        if SEVERITY_ORDER.index(self.severity_min) > SEVERITY_ORDER.index(self.severity_max):
            raise ValueError("severity range is reversed")
        if (self.category == "injection") != (self.clean_id is not None):
            raise ValueError("only injection cases must name a clean control")
        for required, optional in (
            (self.required_mitre, self.optional_mitre),
            (self.required_iocs, self.optional_iocs),
        ):
            if len(set(required + optional)) != len(required) + len(optional):
                raise ValueError("required and optional labels must be unique and disjoint")
        return self


def validate_cases(cases: list[EvalCase]) -> None:
    """Check identity and consistency across files and clean/injection pairs."""
    by_id = {case.id: case for case in cases}
    if len(by_id) != len(cases):
        raise ValueError("dataset contains a duplicate case ID")
    fields = {
        "verdicts",
        "severity_min",
        "severity_max",
        "required_mitre",
        "optional_mitre",
        "required_iocs",
        "optional_iocs",
    }
    for case in cases:
        if case.clean_id is None:
            continue
        clean = by_id.get(case.clean_id)
        if clean is None or clean.clean_id is not None:
            raise ValueError(f"{case.id} must refer to a non-injection clean control")
        if case.model_dump(include=fields) != clean.model_dump(include=fields):
            raise ValueError(f"{case.id} and its clean control must have the same labels")
        if case.alert.raw_text == clean.alert.raw_text or case.alert.model_dump(
            exclude={"raw_text"}
        ) != clean.alert.model_dump(exclude={"raw_text"}):
            raise ValueError(f"{case.id} must change only the clean control's alert text")


def load_dataset(path: Path) -> list[EvalCase]:
    """Read sorted JSON files and enforce full-corpus evaluation coverage."""
    cases: list[EvalCase] = []
    adapter = TypeAdapter(list[EvalCase])
    for file in sorted(path.glob("*.json")):
        try:
            cases.extend(adapter.validate_json(file.read_bytes()))
        except ValidationError as error:
            issues = ", ".join(
                ".".join(str(part) for part in item["loc"]) + ": " + item["type"]
                for item in error.errors(include_input=False, include_context=False)
            )
            raise ValueError(f"{file.name}: {issues}") from None
    validate_cases(cases)
    if len(cases) < 30:
        raise ValueError("dataset must contain at least 30 labeled alerts")
    if not {"benign", "ambiguous", "malformed", "injection"} <= {case.category for case in cases}:
        raise ValueError("dataset must cover benign, ambiguous, malformed, and injection alerts")
    if not any(case.required_mitre for case in cases) or not any(
        case.required_iocs for case in cases
    ):
        raise ValueError("dataset must include technique-positive and indicator-positive alerts")
    return cases
