"""Secret and PII redaction utilities for structured logs and audit metadata."""

from __future__ import annotations

from collections.abc import Mapping, MutableMapping
from typing import Any

REDACTED_VALUE = "[REDACTED]"
_MAX_STRING_LEN = 512

_SENSITIVE_KEY_TOKENS = (
    "authorization",
    "cookie",
    "set-cookie",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "x-api-key",
    "x-telemetry-token",
    "x-signature",
    "private_key",
    "bearer",
    "credential",
    "dsn",
)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    return any(tok in lowered for tok in _SENSITIVE_KEY_TOKENS)


def redact_data(value: Any, *, depth: int = 0) -> Any:
    """Recursively redact sensitive keys and cap overly long strings."""
    if depth > 8:
        return "[TRUNCATED_DEPTH]"

    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for raw_key, item in value.items():
            key = str(raw_key)
            if _is_sensitive_key(key):
                cleaned[key] = REDACTED_VALUE
            else:
                cleaned[key] = redact_data(item, depth=depth + 1)
        return cleaned

    if isinstance(value, list | tuple | set):
        return [redact_data(item, depth=depth + 1) for item in list(value)[:100]]

    if isinstance(value, str):
        if len(value) > _MAX_STRING_LEN:
            return value[:_MAX_STRING_LEN] + "...[TRUNCATED]"
        return value

    return value


def redact_structlog_event(
    _logger: Any, _method_name: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    """Structlog processor ensuring secrets never enter structured logs."""
    for key in list(event_dict.keys()):
        if key in {"event", "level", "timestamp", "logger"}:
            continue
        if _is_sensitive_key(key):
            event_dict[key] = REDACTED_VALUE
        else:
            event_dict[key] = redact_data(event_dict[key])
    return event_dict
