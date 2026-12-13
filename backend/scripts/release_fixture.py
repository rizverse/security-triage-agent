"""Run the isolated loopback mock API for the bounded release checks."""

import uvicorn
from pydantic import SecretStr

from app.asyncio_compat import configure_event_loop
from app.config import Settings


def fixture_settings() -> Settings:
    """Return mock-only settings without reading process or dotenv inputs."""
    return Settings.model_construct(
        api_keys=SecretStr("local-phase-ten-fixture"),
        llm_providers="mock",
        embedding_provider="fake",
        demo_mode=True,
        demo_rate_limit=3,
        api_rate_window_s=86400,
        log_level="WARNING",
    )


def main() -> None:
    """Start the isolated fixture on loopback."""
    configure_event_loop()
    Settings.model_config["env_file"] = None
    from app.main import create_app

    uvicorn.run(create_app(fixture_settings()), host="127.0.0.1", port=8010, log_level="warning")


if __name__ == "__main__":
    main()
