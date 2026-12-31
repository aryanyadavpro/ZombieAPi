"""Safe OpenAPI 3.0/3.1 YAML/JSON parser with size, alias, and depth guards."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import yaml

_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_MAX_YAML_ALIASES = 50
_MAX_NESTING_DEPTH = 40


class SpecValidationError(ValueError):
    """Raised when an uploaded or imported OpenAPI document is unsafe or malformed."""


@dataclass(frozen=True)
class ParsedOperation:
    """Flattened OpenAPI operation contract used for drift & zombie matching."""

    method: str
    path_template: str
    operation_id: str | None
    is_deprecated: bool
    sunset_at: datetime | None
    requires_auth: bool
    is_public: bool
    allowed_query_params: tuple[str, ...]
    expected_statuses: tuple[int, ...]
    tags: tuple[str, ...]


@dataclass(frozen=True)
class ParsedSpec:
    """Validated OpenAPI document ready for database storage."""

    title: str
    version: str
    spec_format: str
    spec_sha256: str
    raw_spec: dict[str, Any]
    default_sunset_at: datetime | None
    operations: tuple[ParsedOperation, ...]


def _parse_iso_datetime(raw: Any) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _check_depth(obj: Any, depth: int = 0) -> None:
    if depth > _MAX_NESTING_DEPTH:
        raise SpecValidationError("OpenAPI document nesting depth exceeds safety limit.")
    if isinstance(obj, dict):
        for val in obj.values():
            _check_depth(val, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _check_depth(item, depth + 1)


def _guard_yaml_aliases(raw_text: str) -> None:
    """Reject excessive YAML alias references (mitigates billion-laughs DoS)."""
    alias_count = 0
    for token in yaml.scan(raw_text, Loader=yaml.SafeLoader):
        if isinstance(token, yaml.AliasToken):
            alias_count += 1
            if alias_count > _MAX_YAML_ALIASES:
                raise SpecValidationError("YAML alias count exceeds safety limit.")


def parse_openapi_bytes(
    raw_bytes: bytes,
    *,
    filename: str = "spec.yaml",
    max_bytes: int = 5_242_880,
) -> ParsedSpec:
    """Safely parse and flatten an OpenAPI 3.0/3.1 YAML or JSON specification."""
    if not raw_bytes:
        raise SpecValidationError("Specification file is empty.")
    if len(raw_bytes) > max_bytes:
        raise SpecValidationError(f"Specification exceeds max allowed size ({max_bytes} bytes).")

    spec_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SpecValidationError("Specification must be valid UTF-8.") from exc

    stripped = raw_text.lstrip()
    if filename.lower().endswith(".json") or stripped.startswith("{"):
        spec_format = "json"
        try:
            doc = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise SpecValidationError("Invalid JSON OpenAPI document.") from exc
    else:
        spec_format = "yaml"
        try:
            _guard_yaml_aliases(raw_text)
            doc = yaml.safe_load(raw_text)
        except yaml.YAMLError as exc:
            raise SpecValidationError("Invalid YAML OpenAPI document.") from exc

    if not isinstance(doc, dict):
        raise SpecValidationError("OpenAPI root document must be an object.")
    _check_depth(doc)

    openapi_ver = str(doc.get("openapi", ""))
    if not openapi_ver.startswith("3."):
        raise SpecValidationError("Only OpenAPI 3.0/3.1 specifications are supported.")

    raw_info = doc.get("info")
    info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
    title = str(info.get("title", "Untitled API"))[:200]
    version = str(info.get("version", "0.0.0"))[:40]
    default_sunset_at = _parse_iso_datetime(doc.get("x-default-sunset"))
    root_security = doc.get("security")

    paths = doc.get("paths")
    if not isinstance(paths, dict) or not paths:
        raise SpecValidationError("OpenAPI specification contains no paths.")

    operations: list[ParsedOperation] = []
    for raw_path, path_item in paths.items():
        if not isinstance(raw_path, str) or not isinstance(path_item, dict):
            continue
        clean_path = raw_path if raw_path.startswith("/") else "/" + raw_path
        clean_path = clean_path.rstrip("/") or "/"
        raw_shared = path_item.get("parameters")
        shared_params: list[Any] = raw_shared if isinstance(raw_shared, list) else []

        for method_key, op_obj in path_item.items():
            method_lower = str(method_key).lower()
            if method_lower not in _HTTP_METHODS or not isinstance(op_obj, dict):
                continue

            # Determine auth requirement (empty security list [] explicitly marks public route).
            op_security = op_obj.get("security", root_security)
            if isinstance(op_security, list):
                is_public = len(op_security) == 0
                requires_auth = not is_public
            else:
                is_public = False
                requires_auth = True

            query_params: set[str] = set()
            raw_op_params = op_obj.get("parameters")
            op_params: list[Any] = raw_op_params if isinstance(raw_op_params, list) else []
            for param in [*shared_params, *op_params]:
                if isinstance(param, dict) and param.get("in") == "query" and param.get("name"):
                    query_params.add(str(param["name"])[:64])

            expected_statuses: list[int] = []
            responses = op_obj.get("responses")
            if isinstance(responses, dict):
                for code_key in responses:
                    if str(code_key).isdigit():
                        expected_statuses.append(int(code_key))

            tags = tuple(str(t)[:64] for t in (op_obj.get("tags") or []) if isinstance(t, str))
            op_sunset = _parse_iso_datetime(op_obj.get("x-sunset")) or default_sunset_at

            operations.append(
                ParsedOperation(
                    method=method_lower.upper(),
                    path_template=clean_path[:256],
                    operation_id=(
                        str(op_obj["operationId"])[:160] if op_obj.get("operationId") else None
                    ),
                    is_deprecated=bool(op_obj.get("deprecated", False)),
                    sunset_at=op_sunset,
                    requires_auth=requires_auth,
                    is_public=is_public,
                    allowed_query_params=tuple(sorted(query_params)),
                    expected_statuses=tuple(sorted(set(expected_statuses))),
                    tags=tags,
                )
            )

    if not operations:
        raise SpecValidationError("OpenAPI specification contains no valid HTTP operations.")

    return ParsedSpec(
        title=title,
        version=version,
        spec_format=spec_format,
        spec_sha256=spec_sha256,
        raw_spec=doc,
        default_sunset_at=default_sunset_at,
        operations=tuple(operations),
    )
