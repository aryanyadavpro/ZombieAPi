"""CLI helper to bootstrap the initial ADMIN account and fail-safe platform settings.

Reads credentials strictly from environment variables (never hardcoded passwords).
Optionally registers an initial upstream service ONLY when both KONG_UPSTREAM_NAME
and KONG_UPSTREAM_URL are explicitly provided.
"""

from __future__ import annotations

import asyncio
import os
import sys

from sqlalchemy import select

from app.config import get_settings
from app.core.audit import append_audit_log
from app.core.security import hash_password
from app.db.models.entities import ApiService, PlatformSetting, User
from app.db.models.enums import EnvTier, UserRole
from app.db.session import dispose_engine, get_session_factory


async def seed_admin() -> None:
    settings = get_settings()
    admin_email = os.getenv("SEED_ADMIN_EMAIL", "").strip().lower()
    admin_password = os.getenv("SEED_ADMIN_PASSWORD", "")
    admin_name = os.getenv("SEED_ADMIN_FULL_NAME", "Platform Administrator").strip()

    if not admin_email or not admin_password:
        raise RuntimeError("SEED_ADMIN_EMAIL and SEED_ADMIN_PASSWORD must be set in environment.")
    if len(admin_password) < 12:
        raise RuntimeError("SEED_ADMIN_PASSWORD must be at least 12 characters long.")

    factory = get_session_factory()
    async with factory() as session:
        user_res = await session.execute(select(User).where(User.email == admin_email))
        admin_user = user_res.scalar_one_or_none()
        if admin_user is None:
            admin_user = User(
                email=admin_email,
                full_name=admin_name,
                password_hash=hash_password(admin_password),
                role=UserRole.ADMIN,
                is_active=True,
            )
            session.add(admin_user)
            await session.flush()
            await append_audit_log(
                session,
                action="user.seed_admin",
                target_type="user",
                target_id=str(admin_user.id),
                actor_type="SYSTEM",
                metadata={"email": admin_email, "role": UserRole.ADMIN.value},
            )
            print(f"Created ADMIN user: {admin_email}")
        else:
            print(f"ADMIN user already exists: {admin_email}")

        # Ensure default platform settings exist (always start DRY_RUN fail-safe)
        defaults = {
            "enforcement_mode": {"value": settings.default_enforcement_mode},
            "auto_quarantine_risk_threshold": {"value": settings.auto_quarantine_risk_threshold},
            "auto_quarantine_max_per_hour": {"value": settings.auto_quarantine_max_per_hour},
            "auto_quarantine_max_traffic_pct": {"value": settings.auto_quarantine_max_traffic_pct},
            "auto_quarantine_min_hits": {"value": settings.auto_quarantine_min_hits},
            "orphan_stale_days": {"value": settings.orphan_stale_days},
            "telemetry_retention_days": {"value": settings.telemetry_retention_days},
        }
        for key, value in defaults.items():
            existing_setting = await session.get(PlatformSetting, key)
            if existing_setting is None:
                session.add(PlatformSetting(key=key, value=value, updated_by=admin_user.id))

        svc_name = settings.kong_upstream_name.strip()
        svc_url = settings.kong_upstream_url.strip()
        if svc_name and svc_url:
            svc_res = await session.execute(select(ApiService).where(ApiService.name == svc_name))
            if svc_res.scalar_one_or_none() is None:
                session.add(
                    ApiService(
                        name=svc_name,
                        host=svc_url,
                        environment=(
                            EnvTier.DEV if settings.app_env == "development" else EnvTier.PROD
                        ),
                        owner_team="platform",
                        is_active=True,
                    )
                )
                print(f"Registered initial service: {svc_name}")

        await session.commit()

    await dispose_engine()
    print("Admin bootstrap completed successfully.")


if __name__ == "__main__":
    try:
        asyncio.run(seed_admin())
    except Exception as exc:  # pragma: no cover
        print(f"Bootstrap failed: {exc}", file=sys.stderr)
        sys.exit(1)
