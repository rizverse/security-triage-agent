from pathlib import Path

from pytest import MonkeyPatch

from app.config import Settings
from app.main import create_app


def test_settings_have_a_default_app_name(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.delenv("ASTTA_APP_NAME", raising=False)

    assert Settings(_env_file=None).app_name == "Autonomous Security & Threat Triage Agent"


def test_settings_read_dotenv_file(tmp_path: Path, monkeypatch: MonkeyPatch) -> None:
    monkeypatch.delenv("ASTTA_APP_NAME", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("ASTTA_APP_NAME=Local Triage\nPOSTGRES_DB=astta\n", encoding="utf-8")

    assert Settings(_env_file=env_file).app_name == "Local Triage"


def test_app_uses_environment_setting_over_dotenv(tmp_path: Path, monkeypatch: MonkeyPatch) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("ASTTA_APP_NAME=Local Triage\n", encoding="utf-8")
    monkeypatch.setenv("ASTTA_APP_NAME", "Environment Triage")

    assert create_app(Settings(_env_file=env_file)).title == "Environment Triage"
