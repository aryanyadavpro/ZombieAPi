"""Authentication routes: Argon2id login, lockout, rotating refresh tokens, logout, me."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import (
    AuthTokenResponse,
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    UserPublic,
)
from app.config import Settings, get_settings
from app.core.audit import append_audit_log
from app.core.rate_limit import SlidingWindowRateLimiter
from app.core.security import (
    create_access_token,
    generate_opaque_token,
    get_current_user,
    hash_client_ip,
    hash_opaque_token,
    hash_password,
    require_roles,
    verify_password,
)
from app.db.models.entities import RefreshToken, User
from app.db.models.enums import UserRole
from app.db.session import get_db_session

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
_login_limiter = SlidingWindowRateLimiter(max_requests=20, window_seconds=60)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.post("/login", response_model=AuthTokenResponse)
async def login(
    body: LoginRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> AuthTokenResponse:
    ip_hash = hash_client_ip(
        _client_ip(request), settings.telemetry_hmac_salt_secret.get_secret_value()
    )
    allowed, retry_after = await _login_limiter.allow(ip_hash)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="rate_limit_exceeded",
            headers={"Retry-After": str(retry_after)},
        )

    email = body.email.lower().strip()
    now = datetime.now(UTC)
    res = await session.execute(select(User).where(User.email == email))
    user = res.scalar_one_or_none()

    if user is None or not user.is_active:
        await append_audit_log(
            session,
            action="auth.login_failed",
            target_type="user",
            target_id=email,
            actor_type="USER",
            actor_ip_hash=ip_hash,
            request_id=getattr(request.state, "request_id", None),
            metadata={"reason": "unknown_or_inactive"},
        )
        await session.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_credentials")

    if user.locked_until is not None and user.locked_until > now:
        await append_audit_log(
            session,
            action="auth.login_blocked_locked",
            target_type="user",
            target_id=str(user.id),
            actor_user_id=user.id,
            actor_type="USER",
            actor_ip_hash=ip_hash,
            request_id=getattr(request.state, "request_id", None),
        )
        await session.commit()
        raise HTTPException(status_code=status.HTTP_423_LOCKED, detail="account_temporarily_locked")

    valid, needs_rehash = verify_password(user.password_hash, body.password)
    if not valid:
        user.failed_login_count += 1
        if user.failed_login_count >= settings.login_max_attempts:
            user.locked_until = now + timedelta(minutes=settings.login_lockout_minutes)
        await append_audit_log(
            session,
            action="auth.login_failed",
            target_type="user",
            target_id=str(user.id),
            actor_user_id=user.id,
            actor_type="USER",
            actor_ip_hash=ip_hash,
            request_id=getattr(request.state, "request_id", None),
            metadata={"failed_count": user.failed_login_count},
        )
        await session.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_credentials")

    # Successful login resets failure counters and rotates Argon2 params if needed.
    user.failed_login_count = 0
    user.locked_until = None
    if needs_rehash:
        user.password_hash = hash_password(body.password)

    access_token = create_access_token(
        user_id=user.id, email=user.email, role=user.role, settings=settings
    )
    raw_refresh = generate_opaque_token(32)
    family_id = uuid.uuid4()
    session.add(
        RefreshToken(
            user_id=user.id,
            token_hash=hash_opaque_token(raw_refresh),
            family_id=family_id,
            expires_at=now + timedelta(seconds=settings.refresh_token_ttl_seconds),
            ip_hash=ip_hash,
            user_agent=(request.headers.get("user-agent") or "")[:256] or None,
        )
    )
    await append_audit_log(
        session,
        action="auth.login_succeeded",
        target_type="user",
        target_id=str(user.id),
        actor_user_id=user.id,
        actor_type="USER",
        actor_ip_hash=ip_hash,
        request_id=getattr(request.state, "request_id", None),
    )
    await session.commit()

    return AuthTokenResponse(
        access_token=access_token,
        refresh_token=raw_refresh,
        expires_in=settings.jwt_access_ttl_seconds,
        user=UserPublic.model_validate(user),
    )


@router.post("/refresh", response_model=AuthTokenResponse)
async def refresh_session(
    body: RefreshRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> AuthTokenResponse:
    now = datetime.now(UTC)
    ip_hash = hash_client_ip(
        _client_ip(request), settings.telemetry_hmac_salt_secret.get_secret_value()
    )
    token_hash = hash_opaque_token(body.refresh_token)

    res = await session.execute(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
    existing = res.scalar_one_or_none()
    if existing is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_refresh_token"
        )

    # Family-based replay detection: reusing a revoked/rotated token revokes the entire family!
    if existing.revoked_at is not None:
        await session.execute(
            update(RefreshToken)
            .where(RefreshToken.family_id == existing.family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        await append_audit_log(
            session,
            action="auth.refresh_replay_detected",
            target_type="refresh_family",
            target_id=str(existing.family_id),
            actor_user_id=existing.user_id,
            actor_type="USER",
            actor_ip_hash=ip_hash,
            request_id=getattr(request.state, "request_id", None),
        )
        await session.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="refresh_token_reused")

    if existing.expires_at <= now:
        existing.revoked_at = now
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="refresh_token_expired"
        )

    user = await session.get(User, existing.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="account_inactive")

    new_raw = generate_opaque_token(32)
    new_token = RefreshToken(
        user_id=user.id,
        token_hash=hash_opaque_token(new_raw),
        family_id=existing.family_id,
        expires_at=now + timedelta(seconds=settings.refresh_token_ttl_seconds),
        ip_hash=ip_hash,
        user_agent=(request.headers.get("user-agent") or "")[:256] or None,
    )
    session.add(new_token)
    await session.flush()

    existing.revoked_at = now
    existing.replaced_by_id = new_token.id
    await session.commit()

    access_token = create_access_token(
        user_id=user.id, email=user.email, role=user.role, settings=settings
    )
    return AuthTokenResponse(
        access_token=access_token,
        refresh_token=new_raw,
        expires_in=settings.jwt_access_ttl_seconds,
        user=UserPublic.model_validate(user),
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    body: LogoutRequest,
    request: Request,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    now = datetime.now(UTC)
    if body.refresh_token:
        token_hash = hash_opaque_token(body.refresh_token)
        res = await session.execute(
            select(RefreshToken).where(
                RefreshToken.token_hash == token_hash, RefreshToken.user_id == user.id
            )
        )
        token_row = res.scalar_one_or_none()
        if token_row is not None:
            await session.execute(
                update(RefreshToken)
                .where(
                    RefreshToken.family_id == token_row.family_id, RefreshToken.revoked_at.is_(None)
                )
                .values(revoked_at=now)
            )

    await append_audit_log(
        session,
        action="auth.logout",
        target_type="user",
        target_id=str(user.id),
        actor_user_id=user.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
    )
    await session.commit()


@router.get("/me", response_model=UserPublic)
async def get_me(
    user: User = Depends(
        require_roles(
            UserRole.VIEWER, UserRole.DEVELOPER, UserRole.SECURITY_ANALYST, UserRole.ADMIN
        )
    ),
) -> UserPublic:
    return UserPublic.model_validate(user)
