"""API endpoint inventory, drift inspector, override, and allowlist endpoints."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import asc, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import (
    EndpointAllowlistRequest,
    EndpointDetail,
    EndpointListResponse,
    EndpointSummary,
    EndpointUpdateRequest,
    PageMeta,
)
from app.core.audit import append_audit_log
from app.core.security import require_roles
from app.db.models.entities import ApiEndpoint, KongPolicy, SpecOperation, User
from app.db.models.enums import (
    ApiClassification,
    EnforcementState,
    RiskSeverity,
    UserRole,
)
from app.db.session import get_db_session

router = APIRouter(prefix="/api/v1/endpoints", tags=["endpoints"])

# Explicit allowlist for ORDER BY columns (never interpolate user input into SQL!).
_SORT_COLUMNS: dict[str, Any] = {
    "risk_score": ApiEndpoint.risk_score,
    "last_seen_at": ApiEndpoint.last_seen_at,
    "total_requests": ApiEndpoint.total_requests,
    "path_template": ApiEndpoint.path_template,
}


@router.get("", response_model=EndpointListResponse)
async def list_endpoints(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    service_id: uuid.UUID | None = Query(default=None),
    classification: ApiClassification | None = Query(default=None),
    severity: RiskSeverity | None = Query(default=None),
    enforcement_state: EnforcementState | None = Query(default=None),
    q: str | None = Query(default=None, max_length=120),
    sort_by: str = Query(default="risk_score"),
    sort_dir: str = Query(default="desc"),
    _user: User = Depends(
        require_roles(
            UserRole.VIEWER, UserRole.DEVELOPER, UserRole.SECURITY_ANALYST, UserRole.ADMIN
        )
    ),
    session: AsyncSession = Depends(get_db_session),
) -> EndpointListResponse:
    stmt = select(ApiEndpoint)
    count_stmt = select(func.count(ApiEndpoint.id))

    filters: list[Any] = []
    if service_id:
        filters.append(ApiEndpoint.service_id == service_id)
    if classification:
        filters.append(ApiEndpoint.classification == classification)
    if severity:
        filters.append(ApiEndpoint.severity == severity)
    if enforcement_state:
        filters.append(ApiEndpoint.enforcement_state == enforcement_state)
    if q:
        safe_q = f"%{q.strip()}%"
        filters.append(ApiEndpoint.path_template.ilike(safe_q))

    for flt in filters:
        stmt = stmt.where(flt)
        count_stmt = count_stmt.where(flt)

    sort_col = _SORT_COLUMNS.get(sort_by, ApiEndpoint.risk_score)
    order_fn = asc if sort_dir.lower() == "asc" else desc
    stmt = stmt.order_by(order_fn(sort_col), desc(ApiEndpoint.last_seen_at))
    stmt = stmt.offset((page - 1) * page_size).limit(page_size)

    total = int((await session.execute(count_stmt)).scalar_one() or 0)
    rows = (await session.execute(stmt)).scalars().all()
    return EndpointListResponse(
        items=[EndpointSummary.model_validate(r) for r in rows],
        meta=PageMeta(page=page, page_size=page_size, total=total),
    )


@router.get("/{endpoint_id}")
async def get_endpoint_detail(
    endpoint_id: uuid.UUID,
    _user: User = Depends(
        require_roles(
            UserRole.VIEWER, UserRole.DEVELOPER, UserRole.SECURITY_ANALYST, UserRole.ADMIN
        )
    ),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    endpoint = await session.get(ApiEndpoint, endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="endpoint_not_found")

    spec_op = (
        await session.get(SpecOperation, endpoint.matched_spec_operation_id)
        if endpoint.matched_spec_operation_id
        else None
    )
    policies_res = await session.execute(
        select(KongPolicy)
        .where(KongPolicy.endpoint_id == endpoint_id)
        .order_by(desc(KongPolicy.created_at))
        .limit(20)
    )
    policies = [
        {
            "id": str(p.id),
            "action": p.action.value,
            "status": p.status.value,
            "sync_state": p.sync_state.value,
            "reason": p.reason,
            "triggered_by": p.triggered_by.value,
            "created_at": p.created_at.isoformat(),
        }
        for p in policies_res.scalars().all()
    ]

    return {
        "endpoint": EndpointDetail.model_validate(endpoint).model_dump(mode="json"),
        "spec_contract": (
            {
                "method": spec_op.method,
                "path_template": spec_op.path_template,
                "is_deprecated": spec_op.is_deprecated,
                "sunset_at": spec_op.sunset_at.isoformat() if spec_op.sunset_at else None,
                "requires_auth": spec_op.requires_auth,
                "is_public": spec_op.is_public,
                "allowed_query_params": spec_op.allowed_query_params,
                "expected_statuses": spec_op.expected_statuses,
            }
            if spec_op
            else None
        ),
        "policy_history": policies,
    }


@router.patch("/{endpoint_id}", response_model=EndpointDetail)
async def update_endpoint(
    endpoint_id: uuid.UUID,
    body: EndpointUpdateRequest,
    request: Request,
    user: User = Depends(
        require_roles(UserRole.DEVELOPER, UserRole.SECURITY_ANALYST, UserRole.ADMIN)
    ),
    session: AsyncSession = Depends(get_db_session),
) -> EndpointDetail:
    endpoint = await session.get(ApiEndpoint, endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="endpoint_not_found")
    if endpoint.version != body.version:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="version_conflict")

    # Only SECURITY_ANALYST / ADMIN may override classification or sunset dates.
    if (
        body.classification_override is not None or body.sunset_at is not None
    ) and user.role not in {UserRole.SECURITY_ANALYST, UserRole.ADMIN}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="analyst_role_required_for_override"
        )

    changes: dict[str, Any] = {}
    if body.owner_team is not None:
        endpoint.owner_team = body.owner_team
        changes["owner_team"] = body.owner_team
    if body.notes is not None:
        endpoint.notes = body.notes
        changes["notes_updated"] = True
    if body.classification_override is not None:
        endpoint.classification_override = body.classification_override
        endpoint.classification = body.classification_override
        changes["classification_override"] = body.classification_override.value
    if body.sunset_at is not None:
        endpoint.sunset_at = body.sunset_at
        changes["sunset_at"] = body.sunset_at.isoformat()

    endpoint.version += 1
    await append_audit_log(
        session,
        action="endpoint.updated",
        target_type="api_endpoint",
        target_id=str(endpoint.id),
        actor_user_id=user.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
        metadata=changes,
    )
    await session.commit()
    return EndpointDetail.model_validate(endpoint)


@router.post("/{endpoint_id}/allowlist", response_model=EndpointDetail)
async def allowlist_endpoint(
    endpoint_id: uuid.UUID,
    body: EndpointAllowlistRequest,
    request: Request,
    user: User = Depends(require_roles(UserRole.SECURITY_ANALYST, UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> EndpointDetail:
    endpoint = await session.get(ApiEndpoint, endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="endpoint_not_found")
    if endpoint.version != body.version:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="version_conflict")

    endpoint.is_allowlisted = True
    endpoint.allowlist_reason = body.reason
    endpoint.classification = ApiClassification.ALLOWLISTED
    endpoint.enforcement_state = EnforcementState.ALLOWLISTED
    endpoint.risk_score = 0
    endpoint.severity = RiskSeverity.LOW
    endpoint.version += 1

    await append_audit_log(
        session,
        action="endpoint.allowlisted",
        target_type="api_endpoint",
        target_id=str(endpoint.id),
        actor_user_id=user.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
        metadata={"endpoint": f"{endpoint.method} {endpoint.path_template}", "reason": body.reason},
    )
    await session.commit()
    return EndpointDetail.model_validate(endpoint)
