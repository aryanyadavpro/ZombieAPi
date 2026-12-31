"""Fail-closed application configuration using Pydantic v2 Settings."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal
from urllib.parse import quote_plus

from cryptography.fernet import Fernet
from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_PLACEHOLDER_MARKERS = (
    "replace_with",
    "changeme",
    "example",
    "placeholder",
    "your-secret",
    "dev-secret",
)
_ALLOWED_JWT_ALGORITHMS = {"HS256", "HS384", "HS512"}


def _is_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


class Settings(BaseSettings):
    """Validated runtime settings. Refuses to boot with missing or weak secrets."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_env: Literal["development", "staging", "production"] = "development"

    # PostgreSQL connection
    postgres_host: str = "localhost"
    postgres_port: int = Field(default=5432, ge=1, le=65535)
    zombieapi_db_name: str = "zombieapi"
    zombieapi_app_user: str = "zombieapi_app"
    zombieapi_app_password: SecretStr
    zombieapi_migrator_user: str = "zombieapi_migrator"
    zombieapi_migrator_password: SecretStr | None = None

    # Kong Gateway (Admin API strictly internal)
    kong_admin_url: str = "http://kong:8001"
    kong_proxy_url: str = "http://kong:8000"
    kong_admin_tls_verify: bool = True
    kong_upstream_name: str = ""
    kong_upstream_url: str = ""

    # Cryptographic & telemetry secrets
    telemetry_ingest_token: SecretStr
    telemetry_hmac_salt_secret: SecretStr
    webhook_encryption_key: SecretStr
    jwt_signing_secret: SecretStr

    # JWT configuration (explicit algorithm pinning)
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = "zombieapi"
    jwt_audience: str = "zombieapi-dashboard"
    jwt_access_ttl_seconds: int = Field(default=900, ge=60, le=3600)
    refresh_token_ttl_seconds: int = Field(default=604800, ge=3600, le=2592000)

    # Cookie & CORS security
    cookie_secure: bool = True
    cors_allowed_origins: str = "http://localhost:3000"

    # Fail-safe policy engine defaults
    default_enforcement_mode: Literal["DRY_RUN", "SEMI_AUTO", "AUTO_ENFORCE"] = "DRY_RUN"
    auto_quarantine_risk_threshold: int = Field(default=85, ge=50, le=100)
    auto_quarantine_max_per_hour: int = Field(default=5, ge=1, le=100)
    auto_quarantine_max_traffic_pct: int = Field(default=20, ge=1, le=100)
    auto_quarantine_min_hits: int = Field(default=5, ge=1, le=1000)
    auto_policy_ttl_hours: int = Field(default=24, ge=1, le=720)

    # Discovery, retention & SSRF guard
    endpoint_cardinality_cap: int = Field(default=5000, ge=100, le=100000)
    telemetry_retention_days: int = Field(default=30, ge=1, le=365)
    orphan_stale_days: int = Field(default=90, ge=1, le=730)
    allow_private_openapi_urls: bool = False
    max_openapi_bytes: int = Field(default=5_242_880, ge=1024, le=20_971_520)

    # Auth throttling
    login_max_attempts: int = Field(default=5, ge=3, le=20)
    login_lockout_minutes: int = Field(default=15, ge=1, le=120)

    @field_validator("jwt_algorithm")
    @classmethod
    def validate_jwt_algorithm(cls, value: str) -> str:
        alg = value.strip().upper()
        if alg not in _ALLOWED_JWT_ALGORITHMS:
            raise ValueError(f"Unsupported or insecure JWT algorithm: {value}")
        return alg

    @field_validator("cors_allowed_origins")
    @classmethod
    def validate_cors_origins(cls, value: str) -> str:
        origins = [o.strip() for o in value.split(",") if o.strip()]
        if not origins:
            raise ValueError("At least one CORS origin must be configured.")
        if "*" in origins:
            raise ValueError("Wildcard '*' is forbidden in CORS_ALLOWED_ORIGINS.")
        return ",".join(origins)

    @field_validator("webhook_encryption_key")
    @classmethod
    def validate_fernet_key(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value().strip()
        if _is_placeholder(raw):
            raise ValueError("WEBHOOK_ENCRYPTION_KEY cannot be a placeholder value.")
        try:
            Fernet(raw.encode("utf-8"))
        except Exception as exc:
            raise ValueError("WEBHOOK_ENCRYPTION_KEY must be a valid 32-byte Fernet key.") from exc
        return value

    @model_validator(mode="after")
    def validate_security_invariants(self) -> Settings:
        secret_fields = {
            "JWT_SIGNING_SECRET": self.jwt_signing_secret.get_secret_value(),
            "TELEMETRY_INGEST_TOKEN": self.telemetry_ingest_token.get_secret_value(),
            "TELEMETRY_HMAC_SALT_SECRET": self.telemetry_hmac_salt_secret.get_secret_value(),
        }
        for name, secret in secret_fields.items():
            if len(secret.encode("utf-8")) < 32:
                raise ValueError(f"{name} must be at least 32 bytes long.")
            if _is_placeholder(secret):
                raise ValueError(f"{name} must not use a placeholder value.")

        db_pw = self.zombieapi_app_password.get_secret_value()
        if not db_pw or _is_placeholder(db_pw):
            raise ValueError(
                "ZOMBIEAPI_APP_PASSWORD must be set to a strong non-placeholder value."
            )

        if self.app_env != "development":
            if not self.cookie_secure:
                raise ValueError("COOKIE_SECURE must be true outside development.")
            if self.allow_private_openapi_urls:
                raise ValueError("ALLOW_PRIVATE_OPENAPI_URLS must be false outside development.")
            if len(db_pw) < 12:
                raise ValueError("ZOMBIEAPI_APP_PASSWORD must be >= 12 chars outside development.")
            if self.app_env == "production" and any(
                not origin.startswith("https://") for origin in self.cors_origins_list
            ):
                raise ValueError("CORS_ALLOWED_ORIGINS must use https:// in production.")

        return self

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.cors_allowed_origins.split(",") if o.strip()]

    @property
    def async_database_url(self) -> str:
        user = quote_plus(self.zombieapi_app_user)
        password = quote_plus(self.zombieapi_app_password.get_secret_value())
        return (
            f"postgresql+asyncpg://{user}:{password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.zombieapi_db_name}"
        )

    @property
    def migrator_database_url(self) -> str:
        if self.migrator_password_value is None:
            raise ValueError("ZOMBIEAPI_MIGRATOR_PASSWORD is required for migrations.")
        user = quote_plus(self.zombieapi_migrator_user)
        password = quote_plus(self.migrator_password_value)
        return (
            f"postgresql+asyncpg://{user}:{password}"
            f"@{self.postgres_host}:{self.postgres_port}/{self.zombieapi_db_name}"
        )

    @property
    def migrator_password_value(self) -> str | None:
        if self.zombieapi_migrator_password is None:
            return None
        return self.zombieapi_migrator_password.get_secret_value()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Cached Settings instance loaded once per process."""
    return Settings()
