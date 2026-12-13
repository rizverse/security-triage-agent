"""Regenerate the checked-in JSON Schema files."""

import json
from pathlib import Path

from pydantic import BaseModel

from app.domain.schemas import Alert, TriageReport

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "docs" / "schema"
SCHEMA_MODELS: dict[str, type[BaseModel]] = {
    "alert.schema.json": Alert,
    "triage_report.schema.json": TriageReport,
}


def export_schemas() -> None:
    """Write deterministic, human-readable schemas at the repository root."""
    SCHEMA_DIR.mkdir(parents=True, exist_ok=True)
    for filename, model in SCHEMA_MODELS.items():
        schema = json.dumps(model.model_json_schema(), indent=2, ensure_ascii=False)
        (SCHEMA_DIR / filename).write_text(f"{schema}\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    export_schemas()
