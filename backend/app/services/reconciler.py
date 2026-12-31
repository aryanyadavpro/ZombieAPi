"""Desired-vs-actual Kong Gateway drift reconciler and self-healer."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit import append_audit_log
from app.db.models.entities import ApiEndpoint, ApiService, KongPolicy
from app.db.models.enums import AnomalyType, PolicyStatus, RiskSeverity, SyncState
from app.services.anomaly_detector import AnomalyCandidate, upsert_anomaly
from app.services.kong_client import KongAdminClient, KongClientError


@dataclass(frozen=True)
class ReconcileSummary:
    """Summary returned by a single reconciliation pass."""

    checked: int
    synced: int
    drifted: int
    errors: int


async def reconcile_kong_policies(
    session: AsyncSession,
    kong_client: KongAdminClient,
    *,
    auto_heal: bool = True,
) -> ReconcileSummary:
    """Compare ACTIVE policies in PostgreSQL against live Kong plugins."""
    active_res = await session.execute(
        select(KongPolicy).where(KongPolicy.status == PolicyStatus.ACTIVE)
    )
    active_policies = list(active_res.scalars().all())
    if not active_policies:
        return ReconcileSummary(checked=0, synced=0, drifted=0, errors=0)

    try:
        live_plugins = await kong_client.list_managed_plugins()
    except KongClientError as exc:
        for policy in active_policies:
            policy.sync_state = SyncState.SYNC_ERROR
            policy.last_error = str(exc)[:500]
        await session.flush()
        return ReconcileSummary(
            checked=len(active_policies), synced=0, drifted=0, errors=len(active_policies)
        )

    plugins_by_id = {str(p.get("id")): p for p in live_plugins}
    synced = 0
    drifted = 0
    errors = 0
    now = datetime.now(UTC)

    for policy in active_policies:
        expected_plugin_name = str(policy.desired_config.get("plugin", ""))
        live = plugins_by_id.get(str(policy.kong_plugin_id)) if policy.kong_plugin_id else None
        is_ok = (
            live is not None
            and bool(live.get("enabled", False))
            and live.get("name") == expected_plugin_name
        )

        if is_ok:
            policy.sync_state = SyncState.SYNCED
            policy.last_synced_at = now
            policy.last_error = None
            synced += 1
            continue

        drifted += 1
        policy.sync_state = SyncState.DRIFT_DETECTED
        endpoint = await session.get(ApiEndpoint, policy.endpoint_id)
        service = await session.get(ApiService, endpoint.service_id) if endpoint else None
        if endpoint and service:
            await upsert_anomaly(
                session,
                service_id=service.id,
                endpoint_id=endpoint.id,
                candidate=AnomalyCandidate(
                    anomaly_type=AnomalyType.KONG_POLICY_DRIFT,
                    severity=RiskSeverity.CRITICAL,
                    title=(
                        f"Kong policy drift detected on {endpoint.method} {endpoint.path_template}"
                    ),
                    description=(
                        f"Active policy {policy.id} ({policy.action.value}) is missing or "
                        "disabled inside Kong Gateway."
                    ),
                    dedup_key=f"kong_drift:{policy.id}",
                    evidence={
                        "expected_plugin": expected_plugin_name,
                        "kong_plugin_id": policy.kong_plugin_id,
                    },
                ),
            )
            await append_audit_log(
                session,
                action="policy.drift_detected",
                target_type="kong_policy",
                target_id=str(policy.id),
                actor_type="SYSTEM",
                metadata={
                    "endpoint": f"{endpoint.method} {endpoint.path_template}",
                    "auto_heal": auto_heal,
                },
            )

            if auto_heal and expected_plugin_name:
                try:
                    route_id, plugin_id, _ = await kong_client.apply_policy(
                        service_name=service.name,
                        method=endpoint.method,
                        path_template=endpoint.path_template,
                        policy_id=str(policy.id),
                        endpoint_id=str(endpoint.id),
                        plugin_name=expected_plugin_name,
                        plugin_config=dict(policy.desired_config.get("config", {})),
                    )
                    policy.kong_route_id = route_id
                    policy.kong_plugin_id = plugin_id
                    policy.sync_state = SyncState.SYNCED
                    policy.last_synced_at = datetime.now(UTC)
                    policy.last_error = None
                    await append_audit_log(
                        session,
                        action="policy.drift_healed",
                        target_type="kong_policy",
                        target_id=str(policy.id),
                        actor_type="SYSTEM",
                        metadata={"kong_plugin_id": plugin_id},
                    )
                except KongClientError as exc:
                    policy.sync_state = SyncState.SYNC_ERROR
                    policy.last_error = str(exc)[:500]
                    errors += 1

    await session.flush()
    return ReconcileSummary(
        checked=len(active_policies),
        synced=synced,
        drifted=drifted,
        errors=errors,
    )
