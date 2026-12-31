"""Security tests for website/service registration (SSRF, RBAC, and safe probe validation)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from app.core.security import get_current_user
from app.db.models.entities import ApiService, User
from app.db.models.enums import EnvTier, UserRole
from app.db.session import get_db_session
from app.main import create_app


def _user(role: UserRole) -> User:
    return User(
        id=uuid.uuid4(),
        email=f"{role.value.lower()}@test.local",
        full_name=role.value,
        password_hash="unused",
        role=role,
        is_active=True,
        failed_login_count=0,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )


class _DummyServiceSession:
    async def get(self, model: Any, pk: Any) -> Any:
        if model is ApiService:
            return ApiService(
                id=pk,
                name="demo-site",
                host="https://example.com",
                environment=EnvTier.PROD,
                is_active=True,
            )
        return None


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8000",
        "http://kong:8001",
        "https://kong:8001",
        "https://postgres:5432",
    ],
)
async def test_connect_service_blocks_ssrf_urls(bad_url: str) -> None:
    app = create_app()
    admin = _user(UserRole.ADMIN)
    app.dependency_overrides[get_current_user] = lambda: admin

    async def _db() -> Any:
        yield _DummyServiceSession()

    app.dependency_overrides[get_db_session] = _db

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        resp = await client.post(
            "/api/v1/services",
            json={"name": "evil-site", "upstream_url": bad_url},
        )
        assert resp.status_code == 400


@pytest.mark.parametrize(
    "bad_path",
    [
        "http://169.254.169.254/",
        "/../secret",
        "no-leading-slash",
        "/path?secret=1",
    ],
)
async def test_probe_rejects_unsafe_paths(bad_path: str) -> None:
    app = create_app()
    analyst = _user(UserRole.SECURITY_ANALYST)
    app.dependency_overrides[get_current_user] = lambda: analyst

    async def _db() -> Any:
        yield _DummyServiceSession()

    app.dependency_overrides[get_db_session] = _db

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        resp = await client.post(
            f"/api/v1/services/{uuid.uuid4()}/probe",
            json={"paths": [bad_path]},
        )
        assert resp.status_code == 422


@pytest.mark.parametrize("role", [UserRole.VIEWER, UserRole.DEVELOPER])
async def test_services_mutations_denied_for_low_roles(role: UserRole) -> None:
    app = create_app()
    user = _user(role)
    app.dependency_overrides[get_current_user] = lambda: user

    async def _db() -> Any:
        yield _DummyServiceSession()

    app.dependency_overrides[get_db_session] = _db

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        r1 = await client.post(
            "/api/v1/services",
            json={"name": "site-a", "upstream_url": "https://example.com"},
        )
        r2 = await client.post(f"/api/v1/services/{uuid.uuid4()}/activate")
        r3 = await client.post(f"/api/v1/services/{uuid.uuid4()}/probe", json={"paths": ["/"]})
        assert r1.status_code == 403
        assert r2.status_code == 403
        assert r3.status_code == 403
