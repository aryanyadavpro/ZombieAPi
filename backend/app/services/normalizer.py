"""Pure deterministic URL path normalizer and anti-poisoning guards."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, urlsplit

MAX_RAW_PATH_BYTES = 1024
MAX_NORMALIZED_LENGTH = 256
MAX_SEGMENTS = 16
MAX_QUERY_KEYS = 32
MAX_QUERY_KEY_LENGTH = 64

_VERSION_RE = re.compile(r"^v\d+(?:\.\d+)?$", re.IGNORECASE)
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_OBJECT_ID_RE = re.compile(r"^[0-9a-f]{24}$", re.IGNORECASE)
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_INT_ID_RE = re.compile(r"^\d+$")
_HEX_TOKEN_RE = re.compile(r"^[0-9a-f]{32,}$", re.IGNORECASE)
_OPAQUE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{24,}$")
_SPEC_PARAM_RE = re.compile(r"^\{[^/{}]+\}$")

_PROBE_PREFIXES = (
    "/.env",
    "/.git",
    "/.svn",
    "/.htaccess",
    "/wp-login.php",
    "/wp-admin",
    "/wp-content",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/pma",
    "/actuator/env",
    "/actuator/heapdump",
    "/server-status",
    "/boaform",
    "/cgi-bin/",
)


@dataclass(frozen=True)
class NormalizedRequestPath:
    """Sanitized, normalized representation of an incoming telemetry path."""

    raw_path_sanitized: str
    normalized_path: str
    query_param_keys: tuple[str, ...]
    is_probe: bool
    double_encoded_flag: bool
    matched_spec_template: str | None = None


def extract_query_keys(query_string: str) -> tuple[str, ...]:
    """Extract sorted unique query parameter KEYS only — values are always discarded."""
    if not query_string:
        return ()
    seen: set[str] = set()
    for key, _value in parse_qsl(query_string, keep_blank_values=True, max_num_fields=64):
        cleaned = key.strip()[:MAX_QUERY_KEY_LENGTH]
        if cleaned:
            seen.add(cleaned)
        if len(seen) >= MAX_QUERY_KEYS:
            break
    return tuple(sorted(seen))


def _is_known_probe(path: str, status_code: int) -> bool:
    if status_code not in {404, 405}:
        return False
    lowered = path.lower()
    return any(lowered == p or lowered.startswith(p + "/") for p in _PROBE_PREFIXES)


def _collapse_segment(segment: str) -> str:
    """Replace high-cardinality dynamic values while preserving API versions."""
    if _VERSION_RE.match(segment):
        return segment.lower()
    if _UUID_RE.match(segment):
        return "{uuid}"
    if _OBJECT_ID_RE.match(segment):
        return "{object_id}"
    if _ISO_DATE_RE.match(segment):
        return "{date}"
    if "@" in segment and "." in segment:
        return "{email}"
    if _INT_ID_RE.match(segment):
        return "{id}"
    if _HEX_TOKEN_RE.match(segment):
        return "{token}"
    if (
        _OPAQUE_TOKEN_RE.match(segment)
        and any(c.isdigit() for c in segment)
        and any(c.isalpha() for c in segment)
    ):
        return "{token}"
    return segment


def _match_spec_template(path: str, templates: Sequence[str]) -> str | None:
    """Match normalized request path against OpenAPI templates (exact static first)."""
    if not templates:
        return None
    template_set = set(templates)
    if path in template_set:
        return path

    parts = [p for p in path.split("/") if p]
    best_template: str | None = None
    best_static_count = -1

    for tpl in templates:
        tpl_parts = [p for p in tpl.split("/") if p]
        if len(tpl_parts) != len(parts):
            continue
        static_count = 0
        matched = True
        for req_seg, tpl_seg in zip(parts, tpl_parts, strict=True):
            if _SPEC_PARAM_RE.match(tpl_seg):
                continue
            if req_seg != tpl_seg:
                matched = False
                break
            static_count += 1
        if matched and static_count > best_static_count:
            best_static_count = static_count
            best_template = tpl

    return best_template


def normalize_path(
    raw_path: str,
    *,
    status_code: int = 200,
    spec_templates: Sequence[str] = (),
    extra_query_keys: Sequence[str] = (),
) -> NormalizedRequestPath:
    """Normalize a raw request path deterministically and flag attacks/probes."""
    bounded = raw_path.encode("utf-8", errors="ignore")[:MAX_RAW_PATH_BYTES].decode(
        "utf-8", errors="ignore"
    )
    split = urlsplit(bounded or "/")
    path_only = split.path or "/"

    once_decoded = unquote(path_only)
    twice_decoded = unquote(once_decoded)
    double_encoded_flag = twice_decoded != once_decoded

    # Collapse repeated slashes and resolve dot segments safely without filesystem access.
    raw_segments: list[str] = []
    for seg in once_decoded.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if raw_segments:
                raw_segments.pop()
            continue
        raw_segments.append(seg)
        if len(raw_segments) >= MAX_SEGMENTS:
            break

    clean_path = "/" + "/".join(raw_segments) if raw_segments else "/"
    sanitized_raw = clean_path[:MAX_NORMALIZED_LENGTH]

    keys_set: set[str] = set(extract_query_keys(split.query))
    for key in extra_query_keys:
        cleaned = key.strip()[:MAX_QUERY_KEY_LENGTH]
        if cleaned:
            keys_set.add(cleaned)
        if len(keys_set) >= MAX_QUERY_KEYS:
            break
    query_keys = tuple(sorted(keys_set))

    if _is_known_probe(clean_path, status_code):
        return NormalizedRequestPath(
            raw_path_sanitized=sanitized_raw,
            normalized_path=sanitized_raw,
            query_param_keys=query_keys,
            is_probe=True,
            double_encoded_flag=double_encoded_flag,
        )

    matched_tpl = _match_spec_template(clean_path, spec_templates)
    if matched_tpl is not None:
        return NormalizedRequestPath(
            raw_path_sanitized=sanitized_raw,
            normalized_path=matched_tpl[:MAX_NORMALIZED_LENGTH],
            query_param_keys=query_keys,
            is_probe=False,
            double_encoded_flag=double_encoded_flag,
            matched_spec_template=matched_tpl,
        )

    collapsed_segments = [_collapse_segment(seg) for seg in raw_segments]
    normalized = "/" + "/".join(collapsed_segments) if collapsed_segments else "/"
    return NormalizedRequestPath(
        raw_path_sanitized=sanitized_raw,
        normalized_path=normalized[:MAX_NORMALIZED_LENGTH],
        query_param_keys=query_keys,
        is_probe=False,
        double_encoded_flag=double_encoded_flag,
    )
