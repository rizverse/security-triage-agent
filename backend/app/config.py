"""Environment-based configuration for the FastAPI service."""

from pathlib import Path
from typing import Literal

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
    abuseipdb_api_key: SecretStr | None = Field(default=None, validation_alias="ABUSEIPDB_API_KEY")
    virustotal_api_key: SecretStr | None = Field(
        default=None, validation_alias="VIRUSTOTAL_API_KEY"
    )
    urlhaus_auth_key: SecretStr | None = Field(default=None, validation_alias="URLHAUS_AUTH_KEY")
    openai_api_key: SecretStr | None = Field(default=None, validation_alias="OPENAI_API_KEY")
    embedding_provider: Literal["auto", "fake", "openai"] = Field(
        default="auto", validation_alias="EMBEDDING_PROVIDER"
    )
    embedding_model: str = Field(
        default="text-embedding-3-small", min_length=1, validation_alias="EMBEDDING_MODEL"
    )
    mitre_version: str = Field(
        default="18.1", pattern=r"^[0-9]+\.[0-9]+$", validation_alias="MITRE_VERSION"
    )
    tool_timeout_s: float = Field(
        default=3, gt=0, allow_inf_nan=False, validation_alias="TOOL_TIMEOUT_S"
    )
