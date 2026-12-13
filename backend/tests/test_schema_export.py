import json

import pytest

from scripts.export_schema import SCHEMA_DIR, SCHEMA_MODELS


@pytest.mark.parametrize("name", SCHEMA_MODELS)
def test_committed_schema_matches_current_model(name: str) -> None:
    path = SCHEMA_DIR / name
    committed_schema = json.loads(path.read_text(encoding="utf-8"))
    assert committed_schema == SCHEMA_MODELS[name].model_json_schema(), (
        "Regenerate schemas with uv run python -m scripts.export_schema from backend/"
    )
