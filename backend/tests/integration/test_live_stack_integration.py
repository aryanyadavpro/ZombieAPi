"""Live PostgreSQL + Kong integration tests.

Run once Docker Compose is up:
    $env:RUN_INTEGRATION_TESTS="1"
    pytest tests/integration/ -q
"""

from __future__ import annotations

import os
import uuid

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError

from app.config import get_settings
from app.db.models.enums import ApiClassification, PolicyAction
from app.db.session import get_session_factory
from app.services.kong_client import KongAdminClient, build_kong_plugin_spec

pytestmark = pytest.mark.skipif(
    os.getenv("RUN_INTEGRATION_TESTS") != "1",
    reason="Requires live Docker Compose stack (set RUN_INTEGRATION_TESTS=1).",
)


async def test_app_role_cannot_update_or_delete_audit_logs() -> None:
    factory = get_session_factory()
    async with factory() as session:
        with pytest.raises(ProgrammingError):
            await session.execute(text("UPDATE audit_logs SET action = 'tampered' WHERE seq = 1"))
        await session.rollback()
        with pytest.raises(ProgrammingError):
            await session.execute(text("DELETE FROM audit_logs WHERE seq = 1"))
        await session.rollback()


async def test_skip_locked_worker_disjoint_claim() -> None:
    factory = get_session_factory()
    job_id = uuid.uuid4()
    async with factory() as s1:
        await s1.execute(
            text(
                "INSERT INTO job_queue (id, job_type, status) VALUES (:id, 'noop_test', 'PENDING')"
            ),
            {"id": job_id},
        )
        await s1.commit()

    async with factory() as conn_a, factory() as conn_b:
        res_a = await conn_a.execute(
            text(
                "SELECT id FROM job_queue WHERE id = :id AND status = 'PENDING' "
                "FOR UPDATE SKIP LOCKED"
            ),
            {"id": job_id},
        )
        res_b = await conn_b.execute(
            text(
                "SELECT id FROM job_queue WHERE id = :id AND status = 'PENDING' "
                "FOR UPDATE SKIP LOCKED"
            ),
            {"id": job_id},
        )
        assert len(res_a.all()) == 1
        assert len(res_b.all()) == 0
        await conn_a.rollback()
        await conn_b.rollback()

    async with factory() as cleanup:
        await cleanup.execute(text("DELETE FROM job_queue WHERE id = :id"), {"id": job_id})
        await cleanup.commit()


async def test_kong_quarantine_and_rollback_end_to_end() -> None:
    settings = get_settings()
    service_name = os.getenv("INTEGRATION_SERVICE_NAME", settings.kong_upstream_name).strip()
    if not service_name:
        pytest.skip("Set INTEGRATION_SERVICE_NAME (or KONG_UPSTREAM_NAME) for routing test.")
    kong = KongAdminClient(
        base_url=settings.kong_admin_url, tls_verify=settings.kong_admin_tls_verify
    )
    assert await kong.health() is True

    policy_id = str(uuid.uuid4())
    endpoint_id = str(uuid.uuid4())
    plugin_name, plugin_cfg = build_kong_plugin_spec(
        action=PolicyAction.QUARANTINE,
        classification=ApiClassification.ZOMBIE,
        policy_short_id=policy_id[:8],
    )
    route_id, plugin_id, prev_snapshot = await kong.apply_policy(
        service_name=service_name,
        method="GET",
        path_template="/api/v1/orders/{id}",
        policy_id=policy_id,
        endpoint_id=endpoint_id,
        plugin_name=plugin_name,
        plugin_config=plugin_cfg,
    )
    try:
        async with httpx.AsyncClient(base_url=settings.kong_proxy_url, timeout=5.0) as client:
            blocked = await client.get("/api/v1/orders/42")
            assert blocked.status_code == 410
            assert blocked.json()["error"] == "endpoint_quarantined"

            active_v2 = await client.get("/api/v2/orders/42")
            assert active_v2.status_code == 200
    finally:
        await kong.rollback_policy(
            kong_route_id=route_id,
            kong_plugin_id=plugin_id,
            previous_snapshot=prev_snapshot,
        )

    async with httpx.AsyncClient(base_url=settings.kong_proxy_url, timeout=5.0) as client:
        restored = await client.get("/api/v1/orders/42")
        assert restored.status_code == 200
