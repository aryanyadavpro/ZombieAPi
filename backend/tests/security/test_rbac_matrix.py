"""RBAC matrix test covering VIEWER, DEVELOPER, SECURITY_ANALYST, and ADMIN roles."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import httpx
import pytest

from app.core.security import get_current_user
from app.db.models.entities import User
from app.db.models.enums import UserRole
from app.db.session import get_db_session
from app.main import create_app


def _fake_user(role: UserRole) -> User:
    return User(
        id=uuid.uuid4(),
        email=f"{role.value.lower()}@test.local",
        full_name=role.value,
        password_hash="unused-in-rbac-override",
        role=role,
        is_active=True,
        failed_login_count=0,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )


async def _dummy_db() -> None:
    yield None  # type: ignore[misc]


@pytest.mark.parametrize(
    ("role", "method", "path", "expected_status"),
    [
        # Audit log strictly ADMIN only
        (UserRole.VIEWER, "GET", "/api/v1/audit", 403),
        (UserRole.DEVELOPER, "GET", "/api/v1/audit", 403),
        (UserRole.SECURITY_ANALYST, "GET", "/api/v1/audit", 403),
        (UserRole.VIEWER, "GET", "/api/v1/audit/verify", 403),
        (UserRole.SECURITY_ANALYST, "GET", "/api/v1/audit/verify", 403),
        # Users management strictly ADMIN only
        (UserRole.VIEWER, "GET", "/api/v1/users", 403),
        (UserRole.DEVELOPER, "GET", "/api/v1/users", 403),
        (UserRole.SECURITY_ANALYST, "GET", "/api/v1/users", 403),
        # Reconciliation strictly ADMIN only
        (UserRole.SECURITY_ANALYST, "POST", "/api/v1/policies/reconcile", 403),
        # Settings write strictly ADMIN only
        (UserRole.VIEWER, "PATCH", "/api/v1/settings", 403),
        (UserRole.DEVELOPER, "PATCH", "/api/v1/settings", 403),
        (UserRole.SECURITY_ANALYST, "PATCH", "/api/v1/settings", 403),
        # Policy mutations strictly SECURITY_ANALYST / ADMIN
        (UserRole.VIEWER, "POST", "/api/v1/policies", 403),
        (UserRole.DEVELOPER, "POST", "/api/v1/policies", 403),
        (UserRole.VIEWER, "POST", "/api/v1/allowlist", 403),
        (UserRole.DEVELOPER, "POST", "/api/v1/allowlist", 403),
        # Spec upload forbidden to VIEWER
        (UserRole.VIEWER, "POST", "/api/v1/specs/upload", 403),
    ],
)
async def test_rbac_denies_unauthorized_roles(
    role: UserRole,
    method: str,
    path: str,
    expected_status: int,
) -> None:
    app = create_app()
    fake = _fake_user(role)
    app.dependency_overrides[get_current_user] = lambda: fake
    app.dependency_overrides[get_db_session] = _dummy_db

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.request(method, path, json={})
        assert resp.status_code == expected_status, (
            f"{role.value} {method} {path} returned {resp.status_code}, expected {expected_status}"
        )
