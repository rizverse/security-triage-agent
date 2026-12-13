"""Ensure the versioned OpenAPI export matches the running application."""

from scripts.export_openapi import OPENAPI_PATH, schema_text


def test_openapi_export_is_current() -> None:
    assert OPENAPI_PATH.read_text(encoding="utf-8") == schema_text()
