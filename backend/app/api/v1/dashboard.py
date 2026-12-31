"""Dashboard overview statistics endpoint."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import TimelinePoint
from app.config import Settings, get_settings
from app.core.security import require_roles
from app.db.models.entities import (
    Anomaly,
    ApiEndpoint,
    ApiService,
    EndpointMetricHourly,
    KongPolicy,
    TelemetryEvent,
)
from app.db.models.enums import (
    AnomalyStatus,
    ApiClassification,
    EnforcementState,
    PolicyStatus,
    RiskSeverity,
    SyncState,
    UserRole,
)
from app.db.session import get_db_session
from app.services.policy_engine import get_enforcement_mode

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])


@router.get("/overview")
async def get_overview(
    _user: Any = Depends(
        require_roles(
            UserRole.VIEWER, UserRole.DEVELOPER, UserRole.SECURITY_ANALYST, UserRole.ADMIN
        )
    ),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    since_24h = datetime.now(UTC) - timedelta(hours=24)

    class_res = await session.execute(
        select(ApiEndpoint.classification, func.count(ApiEndpoint.id)).group_by(
            ApiEndpoint.classification
        )
    )
    by_classification: dict[str, int] = {c.value: 0 for c in ApiClassification}
    total_endpoints = 0
    for cls_val, cnt in class_res.all():
        by_classification[cls_val.value] = int(cnt)
        total_endpoints += int(cnt)

    critical_res = await session.execute(
        select(func.count(ApiEndpoint.id)).where(ApiEndpoint.severity == RiskSeverity.CRITICAL)
    )
    quarantined_res = await session.execute(
        select(func.count(ApiEndpoint.id)).where(
            ApiEndpoint.enforcement_state == EnforcementState.QUARANTINED
        )
    )
    open_anomalies_res = await session.execute(
        select(func.count(Anomaly.id)).where(
            Anomaly.status.in_([AnomalyStatus.OPEN, AnomalyStatus.INVESTIGATING])
        )
    )
    blocked_24h_res = await session.execute(
        select(func.count(TelemetryEvent.id)).where(
            TelemetryEvent.blocked_by_policy.is_(True),
            TelemetryEvent.observed_at >= since_24h,
        )
    )
    probes_24h_res = await session.execute(
        select(func.count(TelemetryEvent.id)).where(
            TelemetryEvent.is_probe.is_(True),
            TelemetryEvent.observed_at >= since_24h,
        )
    )
    pending_policies_res = await session.execute(
        select(func.count(KongPolicy.id)).where(KongPolicy.status == PolicyStatus.PENDING_APPROVAL)
    )
    drift_res = await session.execute(
        select(func.count(KongPolicy.id)).where(
            KongPolicy.status == PolicyStatus.ACTIVE,
            KongPolicy.sync_state != SyncState.SYNCED,
        )
    )
    services_res = await session.execute(select(func.count(ApiService.id)))
    mode = await get_enforcement_mode(session, settings)

    return {
        "enforcement_mode": mode.value,
        "total_services": int(services_res.scalar_one() or 0),
        "total_endpoints": total_endpoints,
        "by_classification": by_classification,
        "critical_risk_count": int(critical_res.scalar_one() or 0),
        "quarantined_count": int(quarantined_res.scalar_one() or 0),
        "open_anomalies_count": int(open_anomalies_res.scalar_one() or 0),
        "blocked_hits_24h": int(blocked_24h_res.scalar_one() or 0),
        "probes_filtered_24h": int(probes_24h_res.scalar_one() or 0),
        "pending_approvals_count": int(pending_policies_res.scalar_one() or 0),
        "kong_drift_count": int(drift_res.scalar_one() or 0),
    }


@router.get("/timeline", response_model=list[TimelinePoint])
async def get_timeline(
    _user: Any = Depends(
        require_roles(
            UserRole.VIEWER, UserRole.DEVELOPER, UserRole.SECURITY_ANALYST, UserRole.ADMIN
        )
    ),
    session: AsyncSession = Depends(get_db_session),
) -> list[TimelinePoint]:
    """Return last 24 hours of aggregated request, unauth-2xx, and blocked counts."""
    since_24h = datetime.now(UTC) - timedelta(hours=24)
    res = await session.execute(
        select(
            EndpointMetricHourly.bucket_hour,
            func.coalesce(func.sum(EndpointMetricHourly.request_count), 0),
            func.coalesce(func.sum(EndpointMetricHourly.unauth_2xx_count), 0),
            func.coalesce(func.sum(EndpointMetricHourly.blocked_count), 0),
        )
        .where(EndpointMetricHourly.bucket_hour >= since_24h)
        .group_by(EndpointMetricHourly.bucket_hour)
        .order_by(EndpointMetricHourly.bucket_hour.asc())
    )
    points: list[TimelinePoint] = []
    for bucket, req_cnt, unauth_cnt, blocked_cnt in res.all():
        points.append(
            TimelinePoint(
                bucket_hour=bucket.astimezone(UTC).strftime("%H:%M"),
                request_count=int(req_cnt or 0),
                unauth_2xx_count=int(unauth_cnt or 0),
                blocked_count=int(blocked_cnt or 0),
            )
        )
    return points
