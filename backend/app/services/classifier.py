"""Pure deterministic endpoint classification engine."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from app.db.models.enums import ApiClassification


@dataclass(frozen=True)
class ClassificationInput:
    """Pure input snapshot for endpoint classification."""

    has_spec_match: bool
    is_deprecated: bool
    sunset_at: datetime | None
    is_allowlisted: bool
    is_probe: bool
    total_requests: int
    last_seen_at: datetime | None
    classification_override: ApiClassification | None = None
    orphan_stale_days: int = 90
    now: datetime | None = None


def classify_endpoint(data: ClassificationInput) -> ApiClassification:
    """Classify an API endpoint according to canonical taxonomy rules."""
    if data.is_allowlisted:
        return ApiClassification.ALLOWLISTED

    if data.classification_override is not None:
        return data.classification_override

    if data.is_probe:
        return ApiClassification.PROBE_NOISE

    now = data.now or datetime.now(UTC)

    if not data.has_spec_match:
        return ApiClassification.SHADOW

    if data.is_deprecated:
        if data.sunset_at is not None and data.sunset_at.astimezone(UTC) <= now:
            return ApiClassification.ZOMBIE
        return ApiClassification.DEPRECATED

    stale_cutoff = now - timedelta(days=data.orphan_stale_days)
    if data.total_requests == 0 or (
        data.last_seen_at is not None and data.last_seen_at.astimezone(UTC) < stale_cutoff
    ):
        return ApiClassification.ORPHAN

    return ApiClassification.DOCUMENTED
