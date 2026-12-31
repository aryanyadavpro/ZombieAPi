"""Security tests for rotating refresh tokens and family-based replay revocation."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from app.core.security import generate_opaque_token, hash_opaque_token
from app.db.models.entities import RefreshToken, User
from app.db.models.enums import UserRole
from app.db.session import get_db_session
from app.main import create_app


class _FakeScalarResult:
    def __init__(self, value: Any) -> None:
        self._value = value

    def scalar_one_or_none(self) -> Any:
        return self._value


class _InMemoryRefreshSession:
    """Minimal async session double simulating refresh_tokens & users for replay testing."""

    def __init__(self, user: User, initial_token: RefreshToken) -> None:
        self.user = user
        self.tokens: dict[str, RefreshToken] = {initial_token.token_hash: initial_token}
        self.audit_actions: list[str] = []

    async def execute(self, stmt: Any, _params: Any = None) -> _FakeScalarResult:
        sql_text = str(stmt)
        if "pg_advisory_xact_lock" in sql_text:
            return _FakeScalarResult(None)
        if "FROM audit_logs" in sql_text:
            return _FakeScalarResult(None)
        if "UPDATE refresh_tokens" in sql_text:
            params = stmt.compile().params
            family_id = next(v for k, v in params.items() if "family_id" in k)
            revoked_at = next(v for k, v in params.items() if "revoked_at" in k)
            for tok in self.tokens.values():
                if tok.family_id == family_id and tok.revoked_at is None:
                    tok.revoked_at = revoked_at
            return _FakeScalarResult(None)
        if "FROM refresh_tokens" in sql_text:
            params = stmt.compile().params
            tok_hash = next(v for k, v in params.items() if "token_hash" in k)
            return _FakeScalarResult(self.tokens.get(tok_hash))
        return _FakeScalarResult(None)

    async def get(self, model: Any, pk: Any) -> Any:
        if model is User and pk == self.user.id:
            return self.user
        return None

    def add(self, obj: Any) -> None:
        if isinstance(obj, RefreshToken):
            if obj.id is None:
                obj.id = uuid.uuid4()
            self.tokens[obj.token_hash] = obj
        elif hasattr(obj, "action"):
            self.audit_actions.append(str(obj.action))

    async def flush(self) -> None:
        pass

    async def commit(self) -> None:
        pass

    async def rollback(self) -> None:
        pass


async def test_refresh_rotation_and_replay_revokes_entire_family() -> None:
    now = datetime.now(UTC)
    user = User(
        id=uuid.uuid4(),
        email="analyst@test.local",
        full_name="Analyst",
        password_hash="unused",
        role=UserRole.SECURITY_ANALYST,
        is_active=True,
        failed_login_count=0,
        created_at=now,
        updated_at=now,
    )
    raw_token_1 = generate_opaque_token(32)
    family_id = uuid.uuid4()
    tok1 = RefreshToken(
        id=uuid.uuid4(),
        user_id=user.id,
        token_hash=hash_opaque_token(raw_token_1),
        family_id=family_id,
        expires_at=now + timedelta(days=7),
        created_at=now,
    )

    fake_session = _InMemoryRefreshSession(user, tok1)

    async def _override_db() -> Any:
        yield fake_session

    app = create_app()
    app.dependency_overrides[get_db_session] = _override_db
    transport = httpx.ASGITransport(app=app)

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Legitimate rotation: token_1 -> token_2
        r1 = await client.post("/api/v1/auth/refresh", json={"refresh_token": raw_token_1})
        assert r1.status_code == 200
        raw_token_2 = r1.json()["refresh_token"]
        assert raw_token_2 != raw_token_1
        assert tok1.revoked_at is not None

        tok2 = fake_session.tokens[hash_opaque_token(raw_token_2)]
        assert tok2.family_id == family_id
        assert tok2.revoked_at is None

        # 2. Replay attack reusing rotated token_1 must return 401 AND revoke token_2!
        r_replay = await client.post("/api/v1/auth/refresh", json={"refresh_token": raw_token_1})
        assert r_replay.status_code == 401
        assert r_replay.json()["error"] == "refresh_token_reused"
        assert tok2.revoked_at is not None
        assert "auth.refresh_replay_detected" in fake_session.audit_actions

        # 3. Legitimate user presenting token_2 after replay is now denied.
        r_after = await client.post("/api/v1/auth/refresh", json={"refresh_token": raw_token_2})
        assert r_after.status_code == 401
