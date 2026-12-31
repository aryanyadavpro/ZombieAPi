"""Pytest configuration setting ephemeral valid test secrets before importing app."""

from __future__ import annotations

import os
import secrets

from cryptography.fernet import Fernet

# Populate valid CSPRNG secrets strictly for the test process (never hardcoded prod keys).
os.environ.setdefault("APP_ENV", "development")
os.environ.setdefault("COOKIE_SECURE", "false")
os.environ.setdefault("ZOMBIEAPI_APP_PASSWORD", secrets.token_urlsafe(18))
os.environ.setdefault("JWT_SIGNING_SECRET", secrets.token_hex(32))
os.environ.setdefault("TELEMETRY_INGEST_TOKEN", secrets.token_hex(32))
os.environ.setdefault("TELEMETRY_HMAC_SALT_SECRET", secrets.token_hex(32))
os.environ.setdefault("WEBHOOK_ENCRYPTION_KEY", Fernet.generate_key().decode("utf-8"))
