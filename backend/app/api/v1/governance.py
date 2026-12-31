"""Tamper-evident audit logs, platform settings, users, system health, and SSE stream."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import (
    AuditListResponse,
    AuditLogPublic,
    AuditVerifyResponse,
    PageMeta,
    SettingsUpdateRequest,
    UserCreateRequest,
    UserPublic,
    UserUpdateRequest,
)
from app.config import Settings, get_settings
from app.core.audit import append_audit_log, verify_audit_chain
from app.core.security import hash_password, require_roles
from app.db.models.entities import AuditLog, JobQueue, PlatformSetting, User
from app.db.models.enums import JobStatus, UserRole
from app.db.session import get_db_session
from app.services.event_bus import subscribe_dashboard_events
from app.services.kong_client import KongAdminClient

router = APIRouter(prefix="/api/v1", tags=["governance"])


@router.get("/audit", response_model=AuditListResponse)
async def list_audit_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    action: str | None = Query(default=None, max_length=80),
    _user: User = Depends(require_roles(UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> AuditListResponse:
    stmt = select(AuditLog)
    count_stmt = select(func.count(AuditLog.seq))
    if action:
        stmt = stmt.where(AuditLog.action == action)
        count_stmt = count_stmt.where(AuditLog.action == action)

    stmt = stmt.order_by(desc(AuditLog.seq)).offset((page - 1) * page_size).limit(page_size)
    total = int((await session.execute(count_stmt)).scalar_one() or 0)
    rows = (await session.execute(stmt)).scalars().all()
    return AuditListResponse(
        items=[AuditLogPublic.model_validate(r) for r in rows],
        meta=PageMeta(page=page, page_size=page_size, total=total),
    )


@router.get("/audit/verify", response_model=AuditVerifyResponse)
async def verify_audit(
    _user: User = Depends(require_roles(UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> AuditVerifyResponse:
    res = await verify_audit_chain(session)
    return AuditVerifyResponse(
        valid=res.valid,
        checked_count=res.checked_count,
        last_seq=res.last_seq,
        last_hash=res.last_hash,
        broken_at_seq=res.broken_at_seq,
        reason=res.reason,
    )


@router.get("/settings")
async def get_platform_settings(
    _user: User = Depends(
        require_roles(
            UserRole.VIEWER, UserRole.DEVELOPER, UserRole.SECURITY_ANALYST, UserRole.ADMIN
        )
    ),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    res = await session.execute(select(PlatformSetting))
    values: dict[str, Any] = {
        "enforcement_mode": settings.default_enforcement_mode,
        "auto_quarantine_risk_threshold": settings.auto_quarantine_risk_threshold,
        "auto_quarantine_max_per_hour": settings.auto_quarantine_max_per_hour,
        "auto_quarantine_max_traffic_pct": settings.auto_quarantine_max_traffic_pct,
        "auto_quarantine_min_hits": settings.auto_quarantine_min_hits,
        "orphan_stale_days": settings.orphan_stale_days,
        "telemetry_retention_days": settings.telemetry_retention_days,
    }
    for row in res.scalars().all():
        if isinstance(row.value, dict) and "value" in row.value:
            values[row.key] = row.value["value"]
    return values


@router.patch("/settings")
async def update_platform_settings(
    body: SettingsUpdateRequest,
    request: Request,
    user: User = Depends(require_roles(UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    updates = body.model_dump(exclude_none=True)
    for key, val in updates.items():
        stored_val = val.value if hasattr(val, "value") else val
        row = await session.get(PlatformSetting, key)
        if row is None:
            session.add(PlatformSetting(key=key, value={"value": stored_val}, updated_by=user.id))
        else:
            row.value = {"value": stored_val}
            row.updated_by = user.id

    await append_audit_log(
        session,
        action="settings.updated",
        target_type="platform_settings",
        actor_user_id=user.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
        metadata={k: (v.value if hasattr(v, "value") else v) for k, v in updates.items()},
    )
    await session.commit()
    return {"updated": list(updates.keys())}


@router.get("/users", response_model=list[UserPublic])
async def list_users(
    _user: User = Depends(require_roles(UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> list[UserPublic]:
    res = await session.execute(select(User).order_by(User.created_at.asc()))
    return [UserPublic.model_validate(u) for u in res.scalars().all()]


@router.post("/users", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
async def create_user(
    body: UserCreateRequest,
    request: Request,
    admin: User = Depends(require_roles(UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> UserPublic:
    email = body.email.lower().strip()
    existing = await session.execute(select(User).where(User.email == email))
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="email_already_exists")

    new_user = User(
        email=email,
        full_name=body.full_name,
        password_hash=hash_password(body.password),
        role=body.role,
        owner_team=body.owner_team,
        is_active=True,
    )
    session.add(new_user)
    await session.flush()
    await append_audit_log(
        session,
        action="user.created",
        target_type="user",
        target_id=str(new_user.id),
        actor_user_id=admin.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
        metadata={"email": email, "role": body.role.value},
    )
    await session.commit()
    return UserPublic.model_validate(new_user)


@router.patch("/users/{user_id}", response_model=UserPublic)
async def update_user(
    user_id: uuid.UUID,
    body: UserUpdateRequest,
    request: Request,
    admin: User = Depends(require_roles(UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> UserPublic:
    target = await session.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="user_not_found")

    changes: dict[str, Any] = {}
    if body.full_name is not None:
        target.full_name = body.full_name
        changes["full_name"] = body.full_name
    if body.role is not None:
        target.role = body.role
        changes["role"] = body.role.value
    if body.owner_team is not None:
        target.owner_team = body.owner_team
        changes["owner_team"] = body.owner_team
    if body.is_active is not None:
        target.is_active = body.is_active
        changes["is_active"] = body.is_active

    await append_audit_log(
        session,
        action="user.updated",
        target_type="user",
        target_id=str(target.id),
        actor_user_id=admin.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
        metadata=changes,
    )
    await session.commit()
    return UserPublic.model_validate(target)


@router.get("/system/health")
async def system_health(
    _user: User = Depends(require_roles(UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    kong_client = KongAdminClient(
        base_url=settings.kong_admin_url, tls_verify=settings.kong_admin_tls_verify
    )
    kong_ok = await kong_client.health()
    pending_jobs_res = await session.execute(
        select(func.count(JobQueue.id)).where(JobQueue.status == JobStatus.PENDING)
    )
    return {
        "database": "ok",
        "kong_admin": "ok" if kong_ok else "unreachable",
        "pending_jobs": int(pending_jobs_res.scalar_one() or 0),
    }


@router.get("/events/stream")
async def stream_events(
    _user: User = Depends(
        require_roles(
            UserRole.VIEWER, UserRole.DEVELOPER, UserRole.SECURITY_ANALYST, UserRole.ADMIN
        )
    ),
    settings: Settings = Depends(get_settings),
) -> StreamingResponse:
    async def _generator() -> Any:
        # Flush an immediate SSE comment so EventSource.onopen turns green right away.
        yield ": connected\n\n"
        async for payload in subscribe_dashboard_events(settings):
            if not payload:
                yield ": keepalive\n\n"
            else:
                yield f"data: {payload}\n\n"

    return StreamingResponse(
        _generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )
