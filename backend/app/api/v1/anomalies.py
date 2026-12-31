"""Anomaly triage queue and escalation endpoints."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import (
    AnomalyEscalateRequest,
    AnomalyListResponse,
    AnomalyPublic,
    AnomalyUpdateRequest,
    PageMeta,
    PolicyPublic,
)
from app.config import Settings, get_settings
from app.core.audit import append_audit_log
from app.core.security import require_roles
from app.db.models.entities import Anomaly, ApiEndpoint, ApiService, User
from app.db.models.enums import (
    AnomalyStatus,
    PolicyTrigger,
    RiskSeverity,
    UserRole,
)
from app.db.session import get_db_session
from app.services.kong_client import KongAdminClient
from app.services.policy_engine import PolicyGuardrailError, create_and_apply_policy

router = APIRouter(prefix="/api/v1/anomalies", tags=["anomalies"])


@router.get("", response_model=AnomalyListResponse)
async def list_anomalies(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    status_filter: AnomalyStatus | None = Query(default=None, alias="status"),
    severity: RiskSeverity | None = Query(default=None),
    _user: User = Depends(
        require_roles(
            UserRole.VIEWER, UserRole.DEVELOPER, UserRole.SECURITY_ANALYST, UserRole.ADMIN
        )
    ),
    session: AsyncSession = Depends(get_db_session),
) -> AnomalyListResponse:
    stmt = select(Anomaly)
    count_stmt = select(func.count(Anomaly.id))
    filters: list[Any] = []
    if status_filter:
        filters.append(Anomaly.status == status_filter)
    if severity:
        filters.append(Anomaly.severity == severity)
    for flt in filters:
        stmt = stmt.where(flt)
        count_stmt = count_stmt.where(flt)

    stmt = (
        stmt.order_by(desc(Anomaly.last_detected_at))
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    total = int((await session.execute(count_stmt)).scalar_one() or 0)
    rows = (await session.execute(stmt)).scalars().all()
    return AnomalyListResponse(
        items=[AnomalyPublic.model_validate(r) for r in rows],
        meta=PageMeta(page=page, page_size=page_size, total=total),
    )


@router.patch("/{anomaly_id}", response_model=AnomalyPublic)
async def update_anomaly(
    anomaly_id: uuid.UUID,
    body: AnomalyUpdateRequest,
    request: Request,
    user: User = Depends(require_roles(UserRole.SECURITY_ANALYST, UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> AnomalyPublic:
    anomaly = await session.get(Anomaly, anomaly_id)
    if anomaly is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="anomaly_not_found")

    if body.status is not None:
        anomaly.status = body.status
        if body.status in {AnomalyStatus.RESOLVED, AnomalyStatus.FALSE_POSITIVE}:
            anomaly.resolved_at = datetime.now(UTC)
    if body.assigned_to is not None:
        anomaly.assigned_to = body.assigned_to
    if body.resolution_notes is not None:
        anomaly.resolution_notes = body.resolution_notes

    await append_audit_log(
        session,
        action="anomaly.triaged",
        target_type="anomaly",
        target_id=str(anomaly.id),
        actor_user_id=user.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
        metadata={"status": anomaly.status.value},
    )
    await session.commit()
    return AnomalyPublic.model_validate(anomaly)


@router.post("/{anomaly_id}/escalate", response_model=PolicyPublic)
async def escalate_anomaly(
    anomaly_id: uuid.UUID,
    body: AnomalyEscalateRequest,
    request: Request,
    user: User = Depends(require_roles(UserRole.SECURITY_ANALYST, UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> PolicyPublic:
    anomaly = await session.get(Anomaly, anomaly_id)
    if anomaly is None or anomaly.endpoint_id is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="anomaly_endpoint_not_found"
        )
    endpoint = await session.get(ApiEndpoint, anomaly.endpoint_id)
    service = await session.get(ApiService, anomaly.service_id)
    if endpoint is None or service is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="endpoint_not_found")

    kong_client = KongAdminClient(
        base_url=settings.kong_admin_url, tls_verify=settings.kong_admin_tls_verify
    )
    try:
        policy = await create_and_apply_policy(
            session,
            settings=settings,
            kong_client=kong_client,
            endpoint=endpoint,
            service=service,
            action=body.action,
            reason=body.reason,
            triggered_by=PolicyTrigger.MANUAL,
            actor_user_id=user.id,
            request_id=getattr(request.state, "request_id", None),
            ttl_hours=body.ttl_hours,
        )
    except PolicyGuardrailError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    anomaly.status = AnomalyStatus.INVESTIGATING
    anomaly.assigned_to = user.id
    await session.commit()
    return PolicyPublic.model_validate(policy)
