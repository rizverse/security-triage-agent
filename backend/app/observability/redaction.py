"""Remove sensitive values before logging, exporting, or persisting telemetry."""

import json
import os
import re
from collections.abc import Iterable

from pydantic import JsonValue
from pydantic_core import to_jsonable_python

REDACTED = "[REDACTED]"
TRUNCATED = "...[TRUNCATED]"
_SECRET_NAME = re.compile(
    r"(?i)(?:^|[_-])(?:key|token|secret|password|passwd|pwd|credential[s]?|authorization)$"
)
_PEM = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S
)
_POSTGRES = re.compile(r"""(?i)\bpostgres(?:ql)?(?:\+[a-z0-9_]+)?://[^\s"'<>]+""")
_URL_AUTH = re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")
_AUTH = re.compile(r"(?i)\b((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/\-=]+")
_TOKEN = re.compile(r"\b(?:sk-|gh[pousr]_|github_pat_|xox[a-z]-|napi_|AIza|AKIA)[A-Za-z0-9_-]{8,}")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_HEX = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_BASE64 = re.compile(r"(?<![\w+/-])[A-Za-z0-9+/_-]{40,}={0,2}(?![\w+/-])")
_EMAIL = re.compile(r"(?i)\b[a-z0-9.!#$%&'*+/=?^_{|}~-]+@[a-z0-9.-]+\.[a-z]{2,}\b")
_CREDENTIAL = re.compile(
    r"""(?ix)(\b(?:[a-z0-9]+[_-])*(?:api[_-]?key|auth[_-]?key|key|password|passwd|pwd|
    secret|credentials?|authorization|(?:access|refresh|session)?[_-]?token)\b["']?\s*[:=]\s*)
    (?:\[REDACTED\]| "(?:\\.|[^"\\])*(?:"|\Z)| '(?:\\.|[^'\\])*(?:'|\Z) | [^\s,;}\]]+)"""
)


class Redactor:
    """Redact patterns and configured values throughout JSON-compatible data."""

    def __init__(self, secrets: Iterable[str] = (), *, emails: bool = False) -> None:
        env = (value for name, value in os.environ.items() if _SECRET_NAME.search(name))
        values = {value for value in (*env, *secrets) if value}
        escaped = {json.dumps(value, ensure_ascii=False)[1:-1] for value in values}
        self._secrets = sorted(values | escaped, key=len, reverse=True)
        self._emails = emails

    def text(self, value: str | None) -> str | None:
        """Mask sensitive data in free text, including embedded credentials."""
        if value is None:
            return None
        value = value.replace("\x00", "\ufffd")
        value = _POSTGRES.sub("postgresql://***", value)
        for secret in self._secrets:
            value = value.replace(secret, REDACTED)
        value = _URL_AUTH.sub(r"\1[REDACTED]@", value)
        value = _AUTH.sub(r"\1[REDACTED]", value)
        value = _CREDENTIAL.sub(r'\1"[REDACTED]"', value)
        for pattern in (_PEM, _TOKEN, _JWT, _HEX, _BASE64):
            value = pattern.sub(REDACTED, value)
        return _EMAIL.sub(REDACTED, value) if self._emails else value

    def json(self, value: object, maximum: int | None = None) -> JsonValue:
        """Redact first, then limit the size of the serialized value."""
        safe = self._walk(to_jsonable_python(value, fallback=lambda item: type(item).__name__))
        if maximum is not None and safe is not None:
            dump = json.dumps(safe, ensure_ascii=False, separators=(",", ":"))
            if len(dump) > maximum:
                preview = dump[: maximum - len(TRUNCATED) - 2]
                while excess := len(json.dumps(preview + TRUNCATED, ensure_ascii=False)) - maximum:
                    if excess < 0:
                        break
                    preview = preview[:-excess]
                return preview + TRUNCATED
        return safe

    def _walk(self, value: JsonValue) -> JsonValue:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {
                self.text(key) or "": REDACTED
                if _SECRET_NAME.search(key) and item is not None
                else self._walk(item)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [self._walk(item) for item in value]
        return value
