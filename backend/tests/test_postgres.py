from pathlib import Path

import psycopg
import pytest

from app.config import Settings


def test_configured_postgres_has_pgvector() -> None:
    url = Settings().database_url
    if url is None or not url.get_secret_value().strip():
        pytest.skip("DATABASE_URL is unset")

    try:
        with psycopg.connect(url.get_secret_value(), connect_timeout=5) as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT extname FROM pg_extension WHERE extname = 'vector'")
                assert cursor.fetchone() == ("vector",)
    except psycopg.Error:
        pytest.fail("Could not verify pgvector using DATABASE_URL", pytrace=False)


def test_database_url_can_be_read_from_dotenv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    env_file = tmp_path / ".env"
    url = "postgresql://localhost/astta"
    env_file.write_text(f"DATABASE_URL={url}\n", encoding="utf-8")
    settings = Settings(_env_file=env_file)
    assert settings.database_url is not None
    assert settings.database_url.get_secret_value() == url
    assert url not in settings.model_dump_json()
