"""Distinguish provider failures from errors in application code."""

import logging
from dataclasses import dataclass
from enum import StrEnum

import anthropic
import httpx
import openai
from google.genai.errors import APIError as GoogleAPIError

_LOG = logging.getLogger(__name__)


class FailureKind(StrEnum):
    """Policy category for a model error."""

    RETRYABLE = "retryable"
    FALLBACK = "fallback"
    FATAL = "fatal"


@dataclass(frozen=True)
class Failure:
    """A safe model failure classification."""

    code: str
    kind: FailureKind
    programmer_error: bool = False

    @property
    def can_fallback(self) -> bool:
        """Whether the next configured model can be tried."""
        return self.kind != FailureKind.FATAL


class ModelFailure(Exception):
    """A classified candidate failure, without raw provider text."""

    def __init__(self, failure: Failure) -> None:
        super().__init__(failure.code)
        self.failure = failure


def _status(error: Exception) -> int | None:
    if isinstance(error, httpx.HTTPStatusError):
        return error.response.status_code
    if isinstance(error, anthropic.APIStatusError | openai.APIStatusError):
        return error.status_code
    if isinstance(error, GoogleAPIError) and isinstance(error.code, int):
        return error.code
    return None


def classify_failure(error: Exception) -> Failure:
    """Classify SDK and HTTP errors without logging their potentially sensitive text."""
    if isinstance(
        error,
        TimeoutError | httpx.TimeoutException | anthropic.APITimeoutError | openai.APITimeoutError,
    ):
        return Failure("timeout", FailureKind.RETRYABLE)
    if (status := _status(error)) is not None:
        if status in {408, 429} or 500 <= status < 600:
            kind = FailureKind.RETRYABLE
        elif status in {401, 403}:
            kind = FailureKind.FALLBACK
        else:
            kind = FailureKind.FATAL
        return Failure(f"http_{status}", kind)
    if isinstance(
        error,
        ConnectionError
        | httpx.RequestError
        | anthropic.APIConnectionError
        | openai.APIConnectionError,
    ):
        return Failure("connection_error", FailureKind.RETRYABLE)
    if isinstance(
        error,
        TypeError
        | AttributeError
        | NameError
        | LookupError
        | AssertionError
        | NotImplementedError
        | ValueError,
    ):
        return Failure("programmer_error", FailureKind.FATAL, programmer_error=True)
    _LOG.error(
        "Unclassified model exception (%s). Allowing provider fallback.", type(error).__name__
    )
    return Failure("provider_error", FailureKind.FALLBACK)
