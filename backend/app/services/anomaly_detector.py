"""Pure anomaly evaluation rules and database upsert helper."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.entities import Anomaly
from app.db.models.enums import (
    AnomalyStatus,
    AnomalyType,
    ApiClassification,
    RiskSeverity,
)


@dataclass(frozen=True)
class AnomalyCandidate:
    """Candidate anomaly emitted by pure evaluation rules."""

    anomaly_type: AnomalyType
    severity: RiskSeverity
    title: str
    description: str
    dedup_key: str
    evidence: dict[str, Any]


@dataclass(frozen=True)
class EndpointAnomalyContext:
    """Snapshot of endpoint telemetry and contract state for anomaly evaluation."""

    endpoint_id: uuid.UUID
    service_id: uuid.UUID
    method: str
    path_template: str
    classification: ApiClassification
    total_requests: int
    unauth_2xx_count: int
    is_public: bool
    is_sensitive: bool
    has_method_drift: bool
    undocumented_query_keys: tuple[str, ...]
    reactivated_after_dormancy: bool
    recent_5m_requests: int
    baseline_hourly_avg: float
    baseline_hourly_std: float
    recent_5m_auth_failures: int
    double_encoded_seen: bool
    blocked_only: bool


def evaluate_endpoint_anomalies(ctx: EndpointAnomalyContext) -> list[AnomalyCandidate]:
    """Evaluate all endpoint-level anomaly rules deterministically."""
    found: list[AnomalyCandidate] = []
    ep_label = f"{ctx.method} {ctx.path_template}"
    ep_key = str(ctx.endpoint_id)
    now_bucket = datetime.now(UTC).strftime("%Y%m%d%H")

    # 1. SHADOW_DISCOVERED
    if ctx.classification == ApiClassification.SHADOW and (
        ctx.total_requests >= 3
        or ctx.is_sensitive
        or (ctx.unauth_2xx_count > 0 and not ctx.is_public)
    ):
        sev = (
            RiskSeverity.CRITICAL
            if (ctx.is_sensitive or ctx.unauth_2xx_count > 0)
            else RiskSeverity.HIGH
        )
        found.append(
            AnomalyCandidate(
                anomaly_type=AnomalyType.SHADOW_DISCOVERED,
                severity=sev,
                title=f"Undocumented shadow endpoint discovered: {ep_label}",
                description=(
                    f"{ep_label} served live traffic ({ctx.total_requests} hits) "
                    "without a matching OpenAPI specification."
                ),
                dedup_key=f"shadow:{ep_key}",
                evidence={
                    "total_requests": ctx.total_requests,
                    "unauth_2xx_count": ctx.unauth_2xx_count,
                    "is_sensitive": ctx.is_sensitive,
                },
            )
        )

    # 2. ZOMBIE_REACTIVATION (or dormant >=7d reactivation)
    if not ctx.blocked_only and (
        ctx.classification == ApiClassification.ZOMBIE or ctx.reactivated_after_dormancy
    ):
        is_zombie = ctx.classification == ApiClassification.ZOMBIE
        bucket_6h = datetime.now(UTC).strftime("%Y%m%d") + f"-{datetime.now(UTC).hour // 6}"
        found.append(
            AnomalyCandidate(
                anomaly_type=AnomalyType.ZOMBIE_REACTIVATION,
                severity=RiskSeverity.CRITICAL if is_zombie else RiskSeverity.HIGH,
                title=(
                    f"Zombie API still receiving traffic: {ep_label}"
                    if is_zombie
                    else f"Dormant API reactivated: {ep_label}"
                ),
                description=(
                    "Deprecated endpoint past its sunset date received live unblocked hits."
                    if is_zombie
                    else "Endpoint reactivated after >= 7 days of inactivity."
                ),
                dedup_key=f"zombie_reactivation:{ep_key}:{bucket_6h}",
                evidence={
                    "total_requests": ctx.total_requests,
                    "classification": ctx.classification.value,
                },
            )
        )

    # 3. UNAUTH_2XX_ACCESS
    if (
        ctx.unauth_2xx_count > 0
        and not ctx.is_public
        and ctx.classification != ApiClassification.ALLOWLISTED
    ):
        found.append(
            AnomalyCandidate(
                anomaly_type=AnomalyType.UNAUTH_2XX_ACCESS,
                severity=RiskSeverity.CRITICAL,
                title=f"Unauthenticated 2xx response on {ep_label}",
                description=(
                    f"Observed {ctx.unauth_2xx_count} successful 2xx response(s) without an "
                    "Authorization or API key header."
                ),
                dedup_key=f"unauth2xx:{ep_key}",
                evidence={"unauth_2xx_count": ctx.unauth_2xx_count},
            )
        )

    # 4. SPEC_METHOD_DRIFT
    if ctx.has_method_drift:
        found.append(
            AnomalyCandidate(
                anomaly_type=AnomalyType.SPEC_METHOD_DRIFT,
                severity=RiskSeverity.HIGH,
                title=f"Undocumented HTTP method on {ep_label}",
                description=(
                    f"Path matched an OpenAPI spec, but method {ctx.method} is undocumented."
                ),
                dedup_key=f"method_drift:{ep_key}",
                evidence={"method": ctx.method, "path_template": ctx.path_template},
            )
        )

    # 5. SPEC_PARAM_DRIFT
    if ctx.undocumented_query_keys:
        sorted_keys = ",".join(sorted(ctx.undocumented_query_keys)[:10])
        found.append(
            AnomalyCandidate(
                anomaly_type=AnomalyType.SPEC_PARAM_DRIFT,
                severity=RiskSeverity.MEDIUM,
                title=f"Undocumented query parameter key(s) on {ep_label}",
                description=f"Observed query key(s) absent from OpenAPI spec: {sorted_keys}",
                dedup_key=f"param_drift:{ep_key}:{sorted_keys[:80]}",
                evidence={"undocumented_keys": list(ctx.undocumented_query_keys[:20])},
            )
        )

    # 6. TRAFFIC_SPIKE
    spike_threshold = max(30.0, (ctx.baseline_hourly_avg / 12.0) + 3.0 * ctx.baseline_hourly_std)
    if ctx.recent_5m_requests > spike_threshold:
        found.append(
            AnomalyCandidate(
                anomaly_type=AnomalyType.TRAFFIC_SPIKE,
                severity=RiskSeverity.HIGH
                if ctx.recent_5m_requests > spike_threshold * 2
                else RiskSeverity.MEDIUM,
                title=f"Traffic spike detected on {ep_label}",
                description=(
                    f"Received {ctx.recent_5m_requests} hits in 5 min "
                    f"(threshold {spike_threshold:.1f})."
                ),
                dedup_key=f"spike:{ep_key}:{now_bucket}",
                evidence={
                    "recent_5m_requests": ctx.recent_5m_requests,
                    "threshold": round(spike_threshold, 2),
                },
            )
        )

    # 7. AUTH_FAILURE_BURST
    if ctx.recent_5m_auth_failures >= 20 and ctx.recent_5m_requests > 0:
        ratio = ctx.recent_5m_auth_failures / ctx.recent_5m_requests
        if ratio > 0.6:
            bucket_30m = (
                datetime.now(UTC).strftime("%Y%m%d%H") + f"-{datetime.now(UTC).minute // 30}"
            )
            found.append(
                AnomalyCandidate(
                    anomaly_type=AnomalyType.AUTH_FAILURE_BURST,
                    severity=RiskSeverity.HIGH,
                    title=f"Authentication failure burst on {ep_label}",
                    description=(
                        f"{ctx.recent_5m_auth_failures} of {ctx.recent_5m_requests} hits "
                        f"({ratio:.0%}) returned 401/403 in 5 min."
                    ),
                    dedup_key=f"auth_fail:{ep_key}:{bucket_30m}",
                    evidence={
                        "auth_failures_5m": ctx.recent_5m_auth_failures,
                        "ratio": round(ratio, 3),
                    },
                )
            )

    # 8. DOUBLE_ENCODING_ATTEMPT
    if ctx.double_encoded_seen:
        found.append(
            AnomalyCandidate(
                anomaly_type=AnomalyType.DOUBLE_ENCODING_ATTEMPT,
                severity=RiskSeverity.HIGH,
                title=f"Double percent-encoding attempt on {ep_label}",
                description=(
                    "Request path contained nested percent-encoding "
                    "indicative of traversal/evasion."
                ),
                dedup_key=f"double_enc:{ep_key}:{now_bucket}",
                evidence={"path_template": ctx.path_template},
            )
        )

    return found


def evaluate_probe_storm(
    *, service_id: uuid.UUID, service_name: str, recent_5m_probes: int
) -> AnomalyCandidate | None:
    """Emit batched PROBE_STORM anomaly when automated scanner hits surge."""
    if recent_5m_probes < 50:
        return None
    bucket_15m = datetime.now(UTC).strftime("%Y%m%d%H") + f"-{datetime.now(UTC).minute // 15}"
    return AnomalyCandidate(
        anomaly_type=AnomalyType.PROBE_STORM,
        severity=RiskSeverity.MEDIUM if recent_5m_probes >= 200 else RiskSeverity.LOW,
        title=f"Scanner probe storm detected on {service_name}",
        description=(
            f"Filtered {recent_5m_probes} automated scanner 404/405 probes in 5 minutes "
            "(excluded from API inventory)."
        ),
        dedup_key=f"probe_storm:{service_id}:{bucket_15m}",
        evidence={"recent_5m_probes": recent_5m_probes},
    )


async def upsert_anomaly(
    session: AsyncSession,
    *,
    service_id: uuid.UUID,
    endpoint_id: uuid.UUID | None,
    candidate: AnomalyCandidate,
) -> tuple[Anomaly, bool]:
    """Insert a new open anomaly or increment occurrence_count if deduplicated."""
    existing_res = await session.execute(
        select(Anomaly).where(
            Anomaly.dedup_key == candidate.dedup_key,
            Anomaly.status.in_([AnomalyStatus.OPEN, AnomalyStatus.INVESTIGATING]),
        )
    )
    existing = existing_res.scalar_one_or_none()
    now = datetime.now(UTC)
    if existing is not None:
        existing.occurrence_count += 1
        existing.last_detected_at = now
        existing.evidence = candidate.evidence
        return existing, False

    row = Anomaly(
        service_id=service_id,
        endpoint_id=endpoint_id,
        anomaly_type=candidate.anomaly_type,
        severity=candidate.severity,
        status=AnomalyStatus.OPEN,
        title=candidate.title[:200],
        description=candidate.description,
        evidence=candidate.evidence,
        dedup_key=candidate.dedup_key[:200],
        occurrence_count=1,
        first_detected_at=now,
        last_detected_at=now,
    )
    session.add(row)
    await session.flush()
    return row, True


def is_dormancy_reactivation(
    previous_last_seen: datetime | None, current_seen: datetime, *, dormant_days: int = 7
) -> bool:
    """Return True if an endpoint went quiet for >= dormant_days before being hit again."""
    if previous_last_seen is None:
        return False
    return (current_seen.astimezone(UTC) - previous_last_seen.astimezone(UTC)) >= timedelta(
        days=dormant_days
    )
