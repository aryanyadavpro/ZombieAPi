"""Policy enforcement engine with anti-outage guardrails, allowlist, and rollback."""

from __future__ import annotations

import fnmatch
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.core.audit import append_audit_log
from app.db.models.entities import (
    ApiEndpoint,
    ApiService,
    KongPolicy,
    PlatformSetting,
    ProtectedAllowlist,
)
from app.db.models.enums import (
    ApiClassification,
    EnforcementMode,
    EnforcementState,
    PolicyAction,
    PolicyStatus,
    PolicyTrigger,
    SyncState,
)
from app.services.kong_client import (
    KongAdminClient,
    KongClientError,
    build_kong_plugin_spec,
)

# Restrict allowlist patterns to safe glob characters (prevents ReDoS!).
_SAFE_GLOB_RE = re.compile(r"^[A-Za-z0-9/_\-{}.*]+$")


class PolicyGuardrailError(ValueError):
    """Raised when a policy action is blocked by safety guardrails."""


def validate_allowlist_pattern(pattern: str) -> str:
    """Validate a protected_allowlist glob pattern safely without user regexes."""
    cleaned = pattern.strip()
    if not cleaned.startswith("/"):
        raise PolicyGuardrailError("Allowlist pattern must start with '/'.")
    if len(cleaned) > 256:
        raise PolicyGuardrailError("Allowlist pattern exceeds 256 characters.")
    if not _SAFE_GLOB_RE.match(cleaned) or "***" in cleaned:
        raise PolicyGuardrailError("Allowlist pattern contains unsupported characters.")
    return cleaned


def pattern_matches_endpoint(pattern: str, path_template: str) -> bool:
    """Match normalized endpoint path against safe glob pattern."""
    return fnmatch.fnmatchcase(path_template, pattern)


@dataclass(frozen=True)
class AutoGuardrailDecision:
    """Outcome of checking anti-outage guardrails for automated policy evaluation."""

    allowed: bool
    reason: str


def check_auto_quarantine_guardrails(
    *,
    classification: ApiClassification,
    risk_score: int,
    total_requests: int,
    is_allowlisted: bool,
    quarantined_last_hour: int,
    traffic_pct_if_quarantined: float,
    risk_threshold: int,
    min_hits: int,
    max_per_hour: int,
    max_traffic_pct: float,
) -> AutoGuardrailDecision:
    """Pure guardrail gate evaluated before any automatic quarantine."""
    if is_allowlisted or classification == ApiClassification.ALLOWLISTED:
        return AutoGuardrailDecision(False, "blocked_by_protected_allowlist")
    if classification not in {ApiClassification.ZOMBIE, ApiClassification.SHADOW}:
        return AutoGuardrailDecision(False, "classification_not_eligible_for_auto_quarantine")
    if risk_score < risk_threshold:
        return AutoGuardrailDecision(False, f"risk_below_threshold_{risk_threshold}")
    if total_requests < min_hits:
        return AutoGuardrailDecision(False, f"insufficient_sample_hits_{min_hits}")
    if quarantined_last_hour >= max_per_hour:
        return AutoGuardrailDecision(False, "circuit_breaker_hourly_cap_reached")
    if traffic_pct_if_quarantined > max_traffic_pct:
        return AutoGuardrailDecision(False, "circuit_breaker_traffic_pct_exceeded")
    return AutoGuardrailDecision(True, "guardrails_passed")


def _action_to_enforcement_state(action: PolicyAction) -> EnforcementState:
    return {
        PolicyAction.MONITOR: EnforcementState.MONITOR,
        PolicyAction.DEPRECATION_HEADERS: EnforcementState.DEPRECATION_HEADERS,
        PolicyAction.RATE_LIMIT: EnforcementState.RATE_LIMITED,
        PolicyAction.IP_ALLOWLIST: EnforcementState.IP_RESTRICTED,
        PolicyAction.QUARANTINE: EnforcementState.QUARANTINED,
    }[action]


async def get_enforcement_mode(session: AsyncSession, settings: Settings) -> EnforcementMode:
    setting = await session.get(PlatformSetting, "enforcement_mode")
    if setting and isinstance(setting.value, dict):
        raw = str(setting.value.get("value", settings.default_enforcement_mode))
        try:
            return EnforcementMode(raw)
        except ValueError:
            return EnforcementMode.DRY_RUN
    return EnforcementMode(settings.default_enforcement_mode)


async def is_endpoint_protected(
    session: AsyncSession, endpoint: ApiEndpoint
) -> tuple[bool, str | None]:
    """Check both endpoint flag and protected_allowlist patterns."""
    if endpoint.is_allowlisted or endpoint.classification == ApiClassification.ALLOWLISTED:
        return True, endpoint.allowlist_reason or "endpoint_allowlisted"

    rules_res = await session.execute(
        select(ProtectedAllowlist).where(
            (ProtectedAllowlist.service_id.is_(None))
            | (ProtectedAllowlist.service_id == endpoint.service_id)
        )
    )
    for rule in rules_res.scalars().all():
        if rule.method and rule.method.upper() != endpoint.method.upper():
            continue
        if pattern_matches_endpoint(rule.path_pattern, endpoint.path_template):
            return True, rule.reason
    return False, None


async def _recent_auto_quarantine_stats(
    session: AsyncSession, target_endpoint: ApiEndpoint
) -> tuple[int, float]:
    one_hour_ago = datetime.now(UTC) - timedelta(hours=1)
    cnt_res = await session.execute(
        select(func.count(KongPolicy.id)).where(
            KongPolicy.action == PolicyAction.QUARANTINE,
            KongPolicy.triggered_by == PolicyTrigger.AUTO_RULE,
            KongPolicy.status == PolicyStatus.ACTIVE,
            KongPolicy.applied_at >= one_hour_ago,
        )
    )
    quarantined_last_hour = int(cnt_res.scalar_one() or 0)

    total_res = await session.execute(
        select(func.coalesce(func.sum(ApiEndpoint.total_requests), 0)).where(
            ApiEndpoint.service_id == target_endpoint.service_id
        )
    )
    service_total = int(total_res.scalar_one() or 0)
    if service_total <= 0:
        return quarantined_last_hour, 0.0
    traffic_pct = (target_endpoint.total_requests / service_total) * 100.0
    return quarantined_last_hour, traffic_pct


async def create_and_apply_policy(
    session: AsyncSession,
    *,
    settings: Settings,
    kong_client: KongAdminClient,
    endpoint: ApiEndpoint,
    service: ApiService,
    action: PolicyAction,
    reason: str,
    triggered_by: PolicyTrigger,
    actor_user_id: uuid.UUID | None = None,
    actor_ip_hash: str | None = None,
    request_id: str | None = None,
    ttl_hours: int | None = None,
    config_overrides: dict[str, Any] | None = None,
) -> KongPolicy:
    """Single safe gateway for creating, gating, applying, and auditing Kong policies."""
    protected, protect_reason = await is_endpoint_protected(session, endpoint)
    if protected and action == PolicyAction.QUARANTINE:
        raise PolicyGuardrailError(
            f"Endpoint is protected by allowlist ({protect_reason}) and cannot be quarantined."
        )

    mode = await get_enforcement_mode(session, settings)
    now = datetime.now(UTC)
    effective_ttl = ttl_hours if ttl_hours is not None else settings.auto_policy_ttl_hours
    expires_at = (now + timedelta(hours=effective_ttl)) if effective_ttl > 0 else None

    policy = KongPolicy(
        id=uuid.uuid4(),
        endpoint_id=endpoint.id,
        action=action,
        desired_config=config_overrides or {},
        status=PolicyStatus.DRY_RUN,
        sync_state=SyncState.SYNCED,
        reason=reason,
        triggered_by=triggered_by,
        created_by=actor_user_id,
        expires_at=expires_at,
    )

    # Anti-outage gate for automated triggers
    if triggered_by == PolicyTrigger.AUTO_RULE and action == PolicyAction.QUARANTINE:
        q_count, traffic_pct = await _recent_auto_quarantine_stats(session, endpoint)
        decision = check_auto_quarantine_guardrails(
            classification=endpoint.classification,
            risk_score=endpoint.risk_score,
            total_requests=endpoint.total_requests,
            is_allowlisted=protected,
            quarantined_last_hour=q_count,
            traffic_pct_if_quarantined=traffic_pct,
            risk_threshold=settings.auto_quarantine_risk_threshold,
            min_hits=settings.auto_quarantine_min_hits,
            max_per_hour=settings.auto_quarantine_max_per_hour,
            max_traffic_pct=float(settings.auto_quarantine_max_traffic_pct),
        )
        if not decision.allowed:
            raise PolicyGuardrailError(f"Auto-quarantine blocked: {decision.reason}")

    # DRY_RUN performs ZERO Kong writes.
    if mode == EnforcementMode.DRY_RUN or action == PolicyAction.MONITOR:
        policy.status = PolicyStatus.DRY_RUN
        session.add(policy)
        await session.flush()
        await append_audit_log(
            session,
            action="policy.dry_run",
            target_type="kong_policy",
            target_id=str(policy.id),
            actor_user_id=actor_user_id,
            actor_type="USER" if actor_user_id else "SYSTEM",
            actor_ip_hash=actor_ip_hash,
            request_id=request_id,
            metadata={
                "endpoint": f"{endpoint.method} {endpoint.path_template}",
                "action": action.value,
                "mode": mode.value,
                "reason": reason,
            },
        )
        return policy

    # SEMI_AUTO requires explicit analyst approval before applying QUARANTINE.
    if (
        mode == EnforcementMode.SEMI_AUTO
        and action == PolicyAction.QUARANTINE
        and triggered_by == PolicyTrigger.AUTO_RULE
    ):
        policy.status = PolicyStatus.PENDING_APPROVAL
        session.add(policy)
        await session.flush()
        await append_audit_log(
            session,
            action="policy.pending_approval",
            target_type="kong_policy",
            target_id=str(policy.id),
            actor_user_id=actor_user_id,
            actor_type="SYSTEM",
            request_id=request_id,
            metadata={
                "endpoint": f"{endpoint.method} {endpoint.path_template}",
                "action": action.value,
                "reason": reason,
            },
        )
        return policy

    plugin_name, plugin_config = build_kong_plugin_spec(
        action=action,
        classification=endpoint.classification,
        policy_short_id=str(policy.id)[:8],
        config_overrides=config_overrides,
        sunset_at=endpoint.sunset_at,
    )
    policy.desired_config = {"plugin": plugin_name, "config": plugin_config}
    session.add(policy)
    await session.flush()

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
        policy.applied_at = now
        policy.last_synced_at = now
        if actor_user_id and triggered_by in {PolicyTrigger.MANUAL, PolicyTrigger.APPROVAL}:
            policy.approved_by = actor_user_id
        endpoint.enforcement_state = _action_to_enforcement_state(action)
        endpoint.version += 1
        audit_action = "policy.applied"
    except KongClientError as exc:
        policy.status = PolicyStatus.FAILED
        policy.sync_state = SyncState.SYNC_ERROR
        policy.last_error = str(exc)[:500]
        audit_action = "policy.apply_failed"

    await append_audit_log(
        session,
        action=audit_action,
        target_type="kong_policy",
        target_id=str(policy.id),
        actor_user_id=actor_user_id,
        actor_type="USER" if actor_user_id else "SYSTEM",
        actor_ip_hash=actor_ip_hash,
        request_id=request_id,
        metadata={
            "endpoint": f"{endpoint.method} {endpoint.path_template}",
            "action": action.value,
            "status": policy.status.value,
            "reason": reason,
        },
    )
    return policy


async def rollback_policy(
    session: AsyncSession,
    *,
    kong_client: KongAdminClient,
    policy: KongPolicy,
    endpoint: ApiEndpoint,
    actor_user_id: uuid.UUID | None = None,
    actor_ip_hash: str | None = None,
    request_id: str | None = None,
    reason: str = "manual_rollback",
    target_status: PolicyStatus = PolicyStatus.ROLLED_BACK,
) -> KongPolicy:
    """Restore prior Kong state from previous_snapshot and audit the rollback."""
    if policy.status == PolicyStatus.ACTIVE:
        await kong_client.rollback_policy(
            kong_route_id=policy.kong_route_id,
            kong_plugin_id=policy.kong_plugin_id,
            previous_snapshot=policy.previous_snapshot,
        )

    policy.status = target_status
    policy.rolled_back_at = datetime.now(UTC)
    policy.sync_state = SyncState.SYNCED
    endpoint.enforcement_state = (
        EnforcementState.ALLOWLISTED if endpoint.is_allowlisted else EnforcementState.MONITOR
    )
    endpoint.version += 1

    await append_audit_log(
        session,
        action="policy.expired" if target_status == PolicyStatus.EXPIRED else "policy.rolled_back",
        target_type="kong_policy",
        target_id=str(policy.id),
        actor_user_id=actor_user_id,
        actor_type="USER" if actor_user_id else "SYSTEM",
        actor_ip_hash=actor_ip_hash,
        request_id=request_id,
        metadata={
            "endpoint": f"{endpoint.method} {endpoint.path_template}",
            "action": policy.action.value,
            "reason": reason,
        },
    )
    return policy
