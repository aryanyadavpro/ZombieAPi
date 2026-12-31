"""Authentication, authorization (RBAC), cryptographic hashing, and webhook HMAC helpers."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.db.models.entities import User
from app.db.models.enums import UserRole
from app.db.session import get_db_session

_password_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
_bearer_scheme = HTTPBearer(auto_error=False)
_WEBHOOK_MAX_SKEW_SECONDS = 300


@dataclass(frozen=True)
class TokenClaims:
    """Verified JWT access token claims."""

    user_id: uuid.UUID
    role: UserRole
    jti: str
    email: str


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return str(_password_hasher.hash(plain_password))


def verify_password(password_hash: str, plain_password: str) -> tuple[bool, bool]:
    """Verify an Argon2id password. Returns (is_valid, needs_rehash)."""
    try:
        valid = bool(_password_hasher.verify(password_hash, plain_password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False, False
    return valid, bool(_password_hasher.check_needs_rehash(password_hash))


def generate_opaque_token(num_bytes: int = 32) -> str:
    """Generate a CSPRNG URL-safe opaque token (e.g., refresh token or webhook secret)."""
    return secrets.token_urlsafe(num_bytes)


def hash_opaque_token(token: str) -> str:
    """Return SHA-256 hex digest of an opaque token for DB storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def hash_client_ip(client_ip: str | None, salt_secret: str) -> str:
    """HMAC-SHA256 hash a client IP so raw IPs are never durably persisted."""
    raw = (client_ip or "unknown").strip().encode("utf-8")
    return hmac.new(salt_secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def verify_constant_time(expected: str, provided: str) -> bool:
    """Constant-time string comparison resistant to timing side-channels."""
    return hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))


def encrypt_secret(plaintext: str, fernet_key: str) -> bytes:
    """Encrypt a secret (e.g., CI/CD webhook HMAC key) using Fernet (AES-128-CBC + HMAC-SHA256)."""
    return Fernet(fernet_key.encode("utf-8")).encrypt(plaintext.encode("utf-8"))


def decrypt_secret(ciphertext: bytes, fernet_key: str) -> str:
    """Decrypt a stored Fernet ciphertext."""
    try:
        return Fernet(fernet_key.encode("utf-8")).decrypt(ciphertext).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("Unable to decrypt stored secret with current key.") from exc


def compute_webhook_signature(secret: str, timestamp: str, raw_body: bytes) -> str:
    """Compute HMAC-SHA256 signature over '<timestamp>.<raw_body>'."""
    signed_payload = timestamp.encode("utf-8") + b"." + raw_body
    digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_signature(
    *,
    secret: str,
    timestamp_header: str,
    signature_header: str,
    raw_body: bytes,
    now: datetime | None = None,
) -> bool:
    """Verify webhook HMAC-SHA256 signature and ±5-minute timestamp replay window."""
    try:
        ts_int = int(timestamp_header.strip())
    except ValueError:
        return False

    current_ts = int((now or datetime.now(UTC)).timestamp())
    if abs(current_ts - ts_int) > _WEBHOOK_MAX_SKEW_SECONDS:
        return False

    expected = compute_webhook_signature(secret, timestamp_header.strip(), raw_body)
    return verify_constant_time(expected, signature_header.strip())


def create_access_token(
    *,
    user_id: uuid.UUID,
    email: str,
    role: UserRole,
    settings: Settings,
) -> str:
    """Mint a short-lived signed JWT access token with explicit claims."""
    now = datetime.now(UTC)
    exp = now + timedelta(seconds=settings.jwt_access_ttl_seconds)
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "email": email,
        "role": role.value,
        "jti": str(uuid.uuid4()),
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    return jwt.encode(
        payload,
        settings.jwt_signing_secret.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )


def decode_access_token(token: str, settings: Settings) -> TokenClaims:
    """Decode and strictly verify a JWT with pinned algorithm and required claims."""
    try:
        payload = jwt.decode(
            token,
            settings.jwt_signing_secret.get_secret_value(),
            algorithms=[settings.jwt_algorithm],
            issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
            options={"require": ["sub", "role", "jti", "iss", "aud", "iat", "nbf", "exp"]},
        )
        return TokenClaims(
            user_id=uuid.UUID(str(payload["sub"])),
            role=UserRole(str(payload["role"])),
            jti=str(payload["jti"]),
            email=str(payload.get("email", "")),
        )
    except (jwt.PyJWTError, ValueError, KeyError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid_or_expired_token",
        ) from exc


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> User:
    """Authenticate caller from Bearer JWT and verify user remains active in DB."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="authentication_required",
        )

    claims = decode_access_token(credentials.credentials, settings)
    result = await session.execute(select(User).where(User.id == claims.user_id))
    user = result.scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="account_inactive_or_missing",
        )
    request.state.actor_user_id = user.id
    return user


def require_roles(
    *allowed_roles: UserRole,
) -> Callable[..., Coroutine[Any, Any, User]]:
    """Default-deny RBAC dependency enforcing explicit allowed roles per route."""
    allowed = frozenset(allowed_roles)

    async def _checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="insufficient_permissions",
            )
        return user

    return _checker
