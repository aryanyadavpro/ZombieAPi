"""Security edge tests for telemetry batch limits, headers, and fail-closed Settings."""

from __future__ import annotations

import secrets

import httpx
import pytest
from cryptography.fernet import Fernet
from pydantic import ValidationError

from app.config import Settings, get_settings
from app.main import create_app


async def test_telemetry_rejects_invalid_json_and_oversized_batch() -> None:
    settings = get_settings()
    token = settings.telemetry_ingest_token.get_secret_value()
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        bad_json = await client.post(
            "/internal/v1/telemetry/kong",
            headers={"X-Telemetry-Token": token, "Content-Type": "application/json"},
            content=b"{broken",
        )
        assert bad_json.status_code == 400
        assert bad_json.json()["error"] == "invalid_json_payload"

        huge_batch = [{"zombieapi_meta": None}] * 501
        oversized = await client.post(
            "/internal/v1/telemetry/kong",
            headers={"X-Telemetry-Token": token},
            json=huge_batch,
        )
        assert oversized.status_code == 413
        assert oversized.json()["error"] == "telemetry_batch_too_large"


async def test_security_response_headers_and_request_id() -> None:
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/healthz", headers={"X-Request-ID": "trace-abc-123"})
        assert resp.status_code == 200
        assert resp.headers["X-Request-ID"] == "trace-abc-123"
        assert resp.headers["X-Content-Type-Options"] == "nosniff"
        assert resp.headers["Cache-Control"] == "no-store"


def test_settings_fail_closed_in_production_and_reject_weak_secrets() -> None:
    valid_key = Fernet.generate_key().decode("utf-8")
    valid_secret = secrets.token_hex(32)

    with pytest.raises(ValidationError, match="COOKIE_SECURE"):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            app_env="production",
            cookie_secure=False,
            zombieapi_app_password=secrets.token_urlsafe(16),
            jwt_signing_secret=valid_secret,
            telemetry_ingest_token=valid_secret,
            telemetry_hmac_salt_secret=valid_secret,
            webhook_encryption_key=valid_key,
        )

    with pytest.raises(ValidationError, match="at least 32 bytes"):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            app_env="development",
            cookie_secure=False,
            zombieapi_app_password=secrets.token_urlsafe(16),
            jwt_signing_secret="too-short",
            telemetry_ingest_token=valid_secret,
            telemetry_hmac_salt_secret=valid_secret,
            webhook_encryption_key=valid_key,
        )

    with pytest.raises(ValidationError, match="Wildcard"):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            app_env="development",
            cookie_secure=False,
            cors_allowed_origins="*",
            zombieapi_app_password=secrets.token_urlsafe(16),
            jwt_signing_secret=valid_secret,
            telemetry_ingest_token=valid_secret,
            telemetry_hmac_salt_secret=valid_secret,
            webhook_encryption_key=valid_key,
        )

    with pytest.raises(ValidationError, match="https://"):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            app_env="production",
            cookie_secure=True,
            cors_allowed_origins="http://dashboard.example.com",
            zombieapi_app_password=secrets.token_urlsafe(16),
            jwt_signing_secret=valid_secret,
            telemetry_ingest_token=valid_secret,
            telemetry_hmac_salt_secret=valid_secret,
            webhook_encryption_key=valid_key,
        )

    prod_ok = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="production",
        cookie_secure=True,
        cors_allowed_origins="https://dashboard.example.com",
        zombieapi_app_password=secrets.token_urlsafe(16),
        jwt_signing_secret=valid_secret,
        telemetry_ingest_token=valid_secret,
        telemetry_hmac_salt_secret=valid_secret,
        webhook_encryption_key=valid_key,
    )
    assert prod_ok.kong_upstream_name == ""
    assert prod_ok.kong_upstream_url == ""
    assert prod_ok.default_enforcement_mode == "DRY_RUN"


async def test_telemetry_service_autocreate_has_no_demo_fallback() -> None:
    from app.services.telemetry_ingest import _get_or_create_service

    class _NoExistingResult:
        def scalar_one_or_none(self) -> None:
            return None

    class _CaptureSession:
        def __init__(self) -> None:
            self.added: list[object] = []

        async def execute(self, _stmt: object) -> _NoExistingResult:
            return _NoExistingResult()

        def add(self, obj: object) -> None:
            self.added.append(obj)

        async def flush(self) -> None:
            return None

    valid_key = Fernet.generate_key().decode("utf-8")
    valid_secret = secrets.token_hex(32)
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="production",
        cookie_secure=True,
        cors_allowed_origins="https://dashboard.example.com",
        zombieapi_app_password=secrets.token_urlsafe(16),
        jwt_signing_secret=valid_secret,
        telemetry_ingest_token=valid_secret,
        telemetry_hmac_salt_secret=valid_secret,
        webhook_encryption_key=valid_key,
    )
    sess = _CaptureSession()
    svc = await _get_or_create_service(sess, "my-real-api", settings)  # type: ignore[arg-type]
    assert svc.host == "unregistered://pending-sync"
    assert "demo" not in svc.host
