"""Environment-based configuration for the FastAPI service."""

from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class ModelPrice(BaseModel):
    """USD per million input and output tokens for a configured model."""

    input: float = Field(ge=0, allow_inf_nan=False)
    output: float = Field(ge=0, allow_inf_nan=False)


class Settings(BaseSettings):
    """Backend settings sourced from environment variables or the root .env file."""

    model_config = SettingsConfigDict(
        env_prefix="ASTTA_",
        env_file=(
            Path(__file__).resolve().parents[2] / ".env",
            Path(__file__).resolve().parents[1] / ".env",
        ),
        env_file_encoding="utf-8",
        extra="ignore",
        validate_by_name=True,
    )

    app_name: str = "Autonomous Security & Threat Triage Agent"
    database_required: bool = Field(default=False, validation_alias="DATABASE_REQUIRED")
    database_url: SecretStr | None = Field(default=None, validation_alias="DATABASE_URL")
    database_url_direct: SecretStr | None = Field(
        default=None, validation_alias="DATABASE_URL_DIRECT"
    )
    trace_max_input_chars: int = Field(
        default=32_768, ge=32, validation_alias="TRACE_MAX_INPUT_CHARS"
    )
    trace_max_output_chars: int = Field(
        default=65_536, ge=32, validation_alias="TRACE_MAX_OUTPUT_CHARS"
    )
    trace_redact_emails: bool = Field(default=False, validation_alias="TRACE_REDACT_EMAILS")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO", validation_alias="LOG_LEVEL"
    )
    otel_enabled: bool = Field(default=False, validation_alias="TRACE_OTEL_ENABLED")

    @property
    def migration_url(self) -> SecretStr | None:
        """Prefer the direct connection for database maintenance."""
        for url in (self.database_url_direct, self.database_url):
            if url is not None and url.get_secret_value().strip():
                return url
        return None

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

    anthropic_api_key: SecretStr | None = Field(default=None, validation_alias="ANTHROPIC_API_KEY")
    google_api_key: SecretStr | None = Field(default=None, validation_alias="GOOGLE_API_KEY")
    llm_providers: str = Field(default="mock", validation_alias="LLM_PROVIDERS")
    llm_timeout_s: float = Field(
        default=15, gt=0, allow_inf_nan=False, validation_alias="LLM_TIMEOUT_S"
    )
    llm_price_table: dict[str, ModelPrice] = Field(
        default_factory=dict, validation_alias="LLM_PRICE_TABLE"
    )
    agent_max_steps: int = Field(default=8, ge=1, le=8, validation_alias="AGENT_MAX_STEPS")
    agent_max_tool_calls: int = Field(
        default=15, ge=1, le=15, validation_alias="AGENT_MAX_TOOL_CALLS"
    )
    agent_time_budget_s: float = Field(
        default=25, gt=0, allow_inf_nan=False, validation_alias="AGENT_TIME_BUDGET_S"
    )
    agent_token_budget: int = Field(default=12_000, ge=1, validation_alias="AGENT_TOKEN_BUDGET")

    llm_repair_attempts: int = Field(default=2, ge=0, le=2, validation_alias="LLM_REPAIR_ATTEMPTS")
    llm_breaker_failure_threshold: int = Field(
        default=3, ge=1, validation_alias="LLM_BREAKER_FAILURE_THRESHOLD"
    )
    llm_breaker_cooldown_s: float = Field(
        default=30, ge=0, allow_inf_nan=False, validation_alias="LLM_BREAKER_COOLDOWN_S"
    )

    cache_similarity_threshold: float = Field(
        default=0.93, ge=0, le=1, validation_alias="CACHE_SIMILARITY_THRESHOLD"
    )
    cache_ioc_min_overlap: float = Field(
        default=1.0, ge=0, le=1, validation_alias="CACHE_IOC_MIN_OVERLAP"
    )
    cache_ttl_s: int = Field(default=3600, ge=1, validation_alias="CACHE_TTL_S")
    cache_reputation_ttl_s: int = Field(
        default=21600, ge=1, validation_alias="CACHE_REPUTATION_TTL_S"
    )
    cache_mitre_ttl_s: int = Field(default=86400, ge=1, validation_alias="CACHE_MITRE_TTL_S")
    cache_embedding_dimension: int = Field(
        default=1536, ge=1, le=2000, validation_alias="CACHE_EMBEDDING_DIMENSION"
    )

    api_keys: SecretStr | None = Field(default=None, validation_alias="API_KEYS")
    demo_mode: bool = Field(default=False, validation_alias="DEMO_MODE")
    cors_origins: list[str] = Field(default_factory=list, validation_alias="CORS_ORIGINS")
    api_rate_limit: int = Field(default=60, ge=1, validation_alias="API_RATE_LIMIT")
    demo_rate_limit: int = Field(default=5, ge=1, validation_alias="DEMO_RATE_LIMIT")
    demo_global_rate_limit: int = Field(default=40, ge=1, validation_alias="DEMO_GLOBAL_RATE_LIMIT")
    demo_token_budget: int = Field(
        default=4000, ge=1, le=4000, validation_alias="DEMO_TOKEN_BUDGET"
    )
    api_rate_window_s: int = Field(default=60, ge=1, validation_alias="API_RATE_WINDOW_S")
    api_max_body_bytes: int = Field(default=131072, ge=1, validation_alias="API_MAX_BODY_BYTES")

    @field_validator("cors_origins")
    @classmethod
    def valid_cors_origins(cls, values: list[str]) -> list[str]:
        """Allow explicit HTTP(S) origins, including localhost development ports."""
        for item in values:
            parsed = urlsplit(item)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.path
                or parsed.query
                or parsed.fragment
                or parsed.port == 0
                or "*" in item
                or any(char.isspace() for char in item)
            ):
                raise ValueError("CORS_ORIGINS must contain explicit HTTP(S) origins")
        return values

    @property
    def api_key_values(self) -> tuple[str, ...]:
        """Return nonblank configured keys for comparison and redaction."""
        configured = self.api_keys.get_secret_value() if self.api_keys else ""
        return tuple(key.strip() for key in configured.split(",") if key.strip())
