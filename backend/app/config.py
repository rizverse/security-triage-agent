"""Environment-based configuration for the FastAPI service."""

from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Backend settings sourced from environment variables or the root .env file."""

    model_config = SettingsConfigDict(
        env_prefix="ASTTA_",
        env_file=Path(__file__).resolve().parents[2] / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Autonomous Security & Threat Triage Agent"
    database_url: SecretStr | None = Field(default=None, validation_alias="DATABASE_URL")
