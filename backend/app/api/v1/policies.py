"""Kong enforcement policy, approval, rollback, reconciliation, and allowlist routes."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import (
    AllowlistRuleCreateRequest,
    AllowlistRulePublic,
    PageMeta,
    PolicyCreateRequest,
    PolicyListResponse,
    PolicyPublic,
    PolicyRollbackRequest,
)
from app.config import Settings, get_settings
from app.core.audit import append_audit_log
from app.core.security import require_roles
from app.db.models.entities import ApiEndpoint, ApiService, KongPolicy, ProtectedAllowlist, User
from app.db.models.enums import PolicyStatus, PolicyTrigger, SyncState, UserRole
from app.db.session import get_db_session
from app.services.kong_client import KongAdminClient, KongClientError, build_kong_plugin_spec
from app.services.policy_engine import (
    PolicyGuardrailError,
    _action_to_enforcement_state,
    create_and_apply_policy,
    is_endpoint_protected,
    rollback_policy,
    validate_allowlist_pattern,
)
from app.services.reconciler import reconcile_kong_policies

router = APIRouter(prefix="/api/v1", tags=["policies"])


def _kong_client(settings: Settings) -> KongAdminClient:
    return KongAdminClient(
        base_url=settings.kong_admin_url, tls_verify=settings.kong_admin_tls_verify
    )


@router.get("/policies", response_model=PolicyListResponse)
async def list_policies(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    status_filter: PolicyStatus | None = Query(default=None, alias="status"),
    _user: User = Depends(
        require_roles(
            UserRole.VIEWER, UserRole.DEVELOPER, UserRole.SECURITY_ANALYST, UserRole.ADMIN
        )
    ),
    session: AsyncSession = Depends(get_db_session),
) -> PolicyListResponse:
    stmt = select(KongPolicy)
    count_stmt = select(func.count(KongPolicy.id))
    if status_filter:
        stmt = stmt.where(KongPolicy.status == status_filter)
        count_stmt = count_stmt.where(KongPolicy.status == status_filter)

    stmt = (
        stmt.order_by(desc(KongPolicy.created_at)).offset((page - 1) * page_size).limit(page_size)
    )
    total = int((await session.execute(count_stmt)).scalar_one() or 0)
    rows = (await session.execute(stmt)).scalars().all()
    return PolicyListResponse(
        items=[PolicyPublic.model_validate(r) for r in rows],
        meta=PageMeta(page=page, page_size=page_size, total=total),
    )


@router.post("/policies", response_model=PolicyPublic, status_code=status.HTTP_201_CREATED)
async def create_policy(
    body: PolicyCreateRequest,
    request: Request,
    user: User = Depends(require_roles(UserRole.SECURITY_ANALYST, UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> PolicyPublic:
    endpoint = await session.get(ApiEndpoint, body.endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="endpoint_not_found")
    service = await session.get(ApiService, endpoint.service_id)
    if service is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="service_not_found")

    try:
        policy = await create_and_apply_policy(
            session,
            settings=settings,
            kong_client=_kong_client(settings),
            endpoint=endpoint,
            service=service,
            action=body.action,
            reason=body.reason,
            triggered_by=PolicyTrigger.MANUAL,
            actor_user_id=user.id,
            request_id=getattr(request.state, "request_id", None),
            ttl_hours=body.ttl_hours,
            config_overrides=body.config_overrides,
        )
    except PolicyGuardrailError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    await session.commit()
    return PolicyPublic.model_validate(policy)


@router.post("/policies/{policy_id}/approve", response_model=PolicyPublic)
async def approve_policy(
    policy_id: uuid.UUID,
    request: Request,
    user: User = Depends(require_roles(UserRole.SECURITY_ANALYST, UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> PolicyPublic:
    policy = await session.get(KongPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="policy_not_found")
    if policy.status != PolicyStatus.PENDING_APPROVAL:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="policy_not_pending")

    endpoint = await session.get(ApiEndpoint, policy.endpoint_id)
    service = await session.get(ApiService, endpoint.service_id) if endpoint else None
    if endpoint is None or service is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="endpoint_not_found")

    protected, protect_reason = await is_endpoint_protected(session, endpoint)
    if protected:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"protected_by_allowlist:{protect_reason}",
        )

    raw_overrides = (
        policy.desired_config.get("config")
        if isinstance(policy.desired_config.get("config"), dict)
        else policy.desired_config
    )
    plugin_name, plugin_config = build_kong_plugin_spec(
        action=policy.action,
        classification=endpoint.classification,
        policy_short_id=str(policy.id)[:8],
        config_overrides=dict(raw_overrides) if raw_overrides else None,
        sunset_at=endpoint.sunset_at,
    )
    policy.desired_config = {"plugin": plugin_name, "config": plugin_config}
    kong_client = _kong_client(settings)
    now = datetime.now(UTC)

    try:
        route_id, plugin_id, prev_snapshot = await kong_client.apply_policy(
            service_name=service.name,
            method=endpoint.method,
            path_template=endpoint.path_template,
            policy_id=str(policy.id),
            endpoint_id=str(endpoint.id),
            plugin_name=plugin_name,
            plugin_config=plugin_config,
        )
        policy.kong_route_id = route_id
        policy.kong_plugin_id = plugin_id
        policy.previous_snapshot = prev_snapshot
        policy.status = PolicyStatus.ACTIVE
        policy.sync_state = SyncState.SYNCED
        policy.approved_by = user.id
        policy.applied_at = now
        policy.last_synced_at = now
        endpoint.enforcement_state = _action_to_enforcement_state(policy.action)
        endpoint.version += 1
    except KongClientError as exc:
        policy.status = PolicyStatus.FAILED
        policy.sync_state = SyncState.SYNC_ERROR
        policy.last_error = str(exc)[:500]

    await append_audit_log(
        session,
        action="policy.approved",
        target_type="kong_policy",
        target_id=str(policy.id),
        actor_user_id=user.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
        metadata={"status": policy.status.value},
    )
    await session.commit()
    return PolicyPublic.model_validate(policy)


@router.post("/policies/{policy_id}/rollback", response_model=PolicyPublic)
async def rollback_policy_endpoint(
    policy_id: uuid.UUID,
    body: PolicyRollbackRequest,
    request: Request,
    user: User = Depends(require_roles(UserRole.SECURITY_ANALYST, UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> PolicyPublic:
    policy = await session.get(KongPolicy, policy_id)
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="policy_not_found")
    endpoint = await session.get(ApiEndpoint, policy.endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="endpoint_not_found")

    try:
        updated = await rollback_policy(
            session,
            kong_client=_kong_client(settings),
            policy=policy,
            endpoint=endpoint,
            actor_user_id=user.id,
            request_id=getattr(request.state, "request_id", None),
            reason=body.reason,
        )
    except KongClientError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY, detail="kong_rollback_failed"
        ) from exc

    await session.commit()
    return PolicyPublic.model_validate(updated)


@router.post("/policies/reconcile")
async def trigger_reconcile(
    _user: User = Depends(require_roles(UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, int]:
    summary = await reconcile_kong_policies(session, _kong_client(settings), auto_heal=True)
    await session.commit()
    return {
        "checked": summary.checked,
        "synced": summary.synced,
        "drifted": summary.drifted,
        "errors": summary.errors,
    }


@router.get("/allowlist", response_model=list[AllowlistRulePublic])
async def list_allowlist(
    _user: User = Depends(
        require_roles(
            UserRole.VIEWER, UserRole.DEVELOPER, UserRole.SECURITY_ANALYST, UserRole.ADMIN
        )
    ),
    session: AsyncSession = Depends(get_db_session),
) -> list[AllowlistRulePublic]:
    res = await session.execute(
        select(ProtectedAllowlist).order_by(desc(ProtectedAllowlist.created_at))
    )
    return [AllowlistRulePublic.model_validate(r) for r in res.scalars().all()]


@router.post("/allowlist", response_model=AllowlistRulePublic, status_code=status.HTTP_201_CREATED)
async def create_allowlist_rule(
    body: AllowlistRuleCreateRequest,
    request: Request,
    user: User = Depends(require_roles(UserRole.SECURITY_ANALYST, UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> AllowlistRulePublic:
    try:
        pattern = validate_allowlist_pattern(body.path_pattern)
    except PolicyGuardrailError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc

    rule = ProtectedAllowlist(
        service_id=body.service_id,
        method=body.method.upper() if body.method else None,
        path_pattern=pattern,
        reason=body.reason,
        created_by=user.id,
    )
    session.add(rule)
    await session.flush()
    await append_audit_log(
        session,
        action="allowlist.created",
        target_type="protected_allowlist",
        target_id=str(rule.id),
        actor_user_id=user.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
        metadata={"pattern": pattern, "method": rule.method, "reason": body.reason},
    )
    await session.commit()
    return AllowlistRulePublic.model_validate(rule)


@router.delete("/allowlist/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_allowlist_rule(
    rule_id: uuid.UUID,
    request: Request,
    user: User = Depends(require_roles(UserRole.SECURITY_ANALYST, UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    rule = await session.get(ProtectedAllowlist, rule_id)
    if rule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="allowlist_rule_not_found"
        )
    await append_audit_log(
        session,
        action="allowlist.deleted",
        target_type="protected_allowlist",
        target_id=str(rule.id),
        actor_user_id=user.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
        metadata={"pattern": rule.path_pattern},
    )
    await session.delete(rule)
    await session.commit()
