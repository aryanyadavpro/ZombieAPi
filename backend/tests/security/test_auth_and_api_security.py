"""Security tests for telemetry auth, RBAC matrix, mass assignment, JWT & webhooks."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import httpx
import jwt
import pytest
from pydantic import ValidationError

from app.api.schemas import EndpointUpdateRequest, LoginRequest, UserCreateRequest
from app.config import get_settings
from app.core.security import (
    compute_webhook_signature,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
    verify_webhook_signature,
)
from app.db.models.enums import UserRole
from app.main import create_app
from app.services.telemetry_ingest import KongLogEnvelope


async def test_telemetry_auth_rejects_missing_or_wrong_token() -> None:
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r1 = await client.post("/internal/v1/telemetry/kong", json=[])
        assert r1.status_code == 401
        r2 = await client.post(
            "/internal/v1/telemetry/kong",
            headers={"X-Telemetry-Token": "wrong-token"},
            json=[],
        )
        assert r2.status_code == 401


def test_telemetry_envelope_ignores_secrets_and_bodies() -> None:
    env = KongLogEnvelope.model_validate(
        {
            "request": {"headers": {"authorization": "Bearer topsecret", "cookie": "sid=xyz"}},
            "response": {"body": "super-secret-pii"},
            "zombieapi_meta": {
                "method": "GET",
                "raw_path": "/api/v1/orders/1",
                "status_code": 200,
                "auth_present": True,
                "auth_scheme": "bearer",
                "authorization": "Bearer MUST_BE_DROPPED",
            },
        }
    )
    dumped = env.model_dump_json()
    assert "topsecret" not in dumped
    assert "sid=xyz" not in dumped
    assert "super-secret-pii" not in dumped
    assert "MUST_BE_DROPPED" not in dumped

    # OpenResty/Lua cjson encodes empty tables as `{}` rather than `[]`.
    lua_empty = KongLogEnvelope.model_validate(
        {
            "zombieapi_meta": {
                "method": "GET",
                "raw_path": "/api/v1/orders/42",
                "status_code": 200,
                "query_param_keys": {},
            }
        }
    )
    assert lua_empty.zombieapi_meta is not None
    assert lua_empty.zombieapi_meta.query_param_keys == []


async def test_unauthenticated_requests_denied_on_protected_routes() -> None:
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        for path in (
            "/api/v1/dashboard/overview",
            "/api/v1/endpoints",
            "/api/v1/anomalies",
            "/api/v1/policies",
            "/api/v1/audit",
            "/api/v1/audit/verify",
            "/api/v1/users",
            "/api/v1/settings",
        ):
            resp = await client.get(path)
            assert resp.status_code == 401, f"{path} returned {resp.status_code}"


def test_mass_assignment_rejected() -> None:
    with pytest.raises(ValidationError):
        EndpointUpdateRequest.model_validate({"version": 1, "is_allowlisted": True})
    with pytest.raises(ValidationError):
        EndpointUpdateRequest.model_validate({"version": 1, "enforcement_state": "MONITOR"})
    with pytest.raises(ValidationError):
        LoginRequest.model_validate(
            {"email": "a@example.com", "password": "password1234", "role": "ADMIN"}
        )
    with pytest.raises(ValidationError):
        UserCreateRequest.model_validate(
            {
                "email": "a@example.com",
                "full_name": "Alice",
                "password": "password123456",
                "is_superuser": True,
            }
        )


def test_jwt_pinning_argon2_and_webhook_hmac() -> None:
    settings = get_settings()
    pw_hash = hash_password("StrongPassphrase!123")
    ok, _ = verify_password(pw_hash, "StrongPassphrase!123")
    bad, _ = verify_password(pw_hash, "WrongPassword!123")
    assert ok is True
    assert bad is False

    uid = uuid.uuid4()
    tok = create_access_token(
        user_id=uid, email="a@test.local", role=UserRole.VIEWER, settings=settings
    )
    claims = decode_access_token(tok, settings)
    assert claims.user_id == uid
    assert claims.role == UserRole.VIEWER

    # Forged alg=none token must be rejected
    none_tok = jwt.encode(
        {
            "sub": str(uid),
            "role": "ADMIN",
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
        },
        "",
        algorithm="none",
    )
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as exc_info:
        decode_access_token(none_tok, settings)
    assert exc_info.value.status_code == 401

    # Webhook HMAC verification + replay rejection
    now = datetime.now(UTC)
    ts = str(int(now.timestamp()))
    body = b"openapi: 3.1.0"
    sig = compute_webhook_signature("wh-secret-value", ts, body)
    assert (
        verify_webhook_signature(
            secret="wh-secret-value",
            timestamp_header=ts,
            signature_header=sig,
            raw_body=body,
            now=now,
        )
        is True
    )
    old_ts = str(int((now - timedelta(minutes=10)).timestamp()))
    old_sig = compute_webhook_signature("wh-secret-value", old_ts, body)
    assert (
        verify_webhook_signature(
            secret="wh-secret-value",
            timestamp_header=old_ts,
            signature_header=old_sig,
            raw_body=body,
            now=now,
        )
        is False
    )
