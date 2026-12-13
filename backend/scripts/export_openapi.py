"""Regenerate the checked-in HTTP OpenAPI description."""

import json
from pathlib import Path

from app.config import Settings
from app.main import create_app

OPENAPI_PATH = Path(__file__).resolve().parents[2] / "docs" / "schema" / "openapi.json"


def schema_text() -> str:
    """Build a stable OpenAPI document independent of local credentials."""
    settings = Settings(_env_file=None).model_copy(
        update={
            "app_name": "Autonomous Security & Threat Triage Agent",
            "database_url": None,
            "llm_providers": "mock",
            "api_keys": None,
        }
    )
    return json.dumps(create_app(settings).openapi(), indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    OPENAPI_PATH.write_text(schema_text(), encoding="utf-8", newline="\n")
