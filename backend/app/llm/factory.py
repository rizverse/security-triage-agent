"""Build ordered chat model candidates without executing a model call."""

import logging
from dataclasses import dataclass

from langchain.chat_models import init_chat_model
from langchain_core.language_models import BaseChatModel

from app.config import Settings
from app.llm.mock_llm import MockLLM

_LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class Candidate:
    """A configured model and its report identity."""

    provider: str
    label: str
    model: BaseChatModel
    demo: bool = False


def _mock() -> Candidate:
    return Candidate("mock", "mock", MockLLM(cache=False), demo=True)


def build_candidates(settings: Settings) -> list[Candidate]:
    """Build available candidates in configured order, defaulting to offline mock."""
    keys = {
        "anthropic": settings.anthropic_api_key,
        "openai": settings.openai_api_key,
        "google_genai": settings.google_api_key,
    }
    candidates = []
    for index, entry in enumerate(settings.llm_providers.split(","), start=1):
        entry = entry.strip()
        if not entry:
            continue
        if entry == "mock":
            candidates.append(_mock())
            continue
        provider, _, model = (part.strip() for part in entry.partition(":"))
        if provider not in keys or not model:
            _LOG.info(
                "Skipping LLM_PROVIDERS entry %s because its provider or model is invalid", index
            )
            continue
        key = keys[provider]
        if key is None or not key.get_secret_value().strip():
            _LOG.info("Skipping %s candidate because of a missing API key", provider)
            continue
        try:
            chat_model = init_chat_model(
                model,
                model_provider=provider,
                temperature=0,
                timeout=settings.llm_timeout_s,
                max_retries=0,
                api_key=key.get_secret_value().strip(),
                cache=False,
            )
        except (ValueError, ImportError, TypeError):
            _LOG.info("Skipping %s candidate because model initialization failed", provider)
            continue
        if isinstance(chat_model, BaseChatModel):
            candidates.append(Candidate(provider, f"{provider}:{model}", chat_model))
    if not candidates:
        _LOG.info("No configured chat model is available. Using the offline mock.")
    return candidates or [_mock()]
