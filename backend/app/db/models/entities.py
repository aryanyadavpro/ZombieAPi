"""SQLAlchemy 2.0 ORM definitions for all 15 canonical ZombieAPI tables."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.models.enums import (
    AnomalyStatus,
    AnomalyType,
    ApiClassification,
    EnforcementState,
    EnvTier,
    JobStatus,
    PolicyAction,
    PolicyStatus,
    PolicyTrigger,
    RiskSeverity,
    SyncState,
    UserRole,
)


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    email: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[UserRole] = mapped_column(
        Enum(UserRole, name="user_role"), nullable=False, default=UserRole.VIEWER
    )
    owner_team: Mapped[str | None] = mapped_column(String(80), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    failed_login_count: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    __table_args__ = (
        Index("ix_refresh_tokens_family", "family_id"),
        Index(
            "ix_refresh_tokens_user_active",
            "user_id",
            postgresql_where=text("revoked_at IS NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    family_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    replaced_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("refresh_tokens.id"), nullable=True
    )
    ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(256), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ApiService(Base):
    __tablename__ = "api_services"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    kong_service_id: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    environment: Mapped[EnvTier] = mapped_column(
        Enum(
            EnvTier,
            name="env_tier",
            values_callable=lambda enum_cls: [member.value for member in enum_cls],
        ),
        nullable=False,
        default=EnvTier.PROD,
    )
    owner_team: Mapped[str | None] = mapped_column(String(80), nullable=True)
    probe_count_window: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class OpenApiSpec(Base):
    __tablename__ = "openapi_specs"
    __table_args__ = (
        UniqueConstraint("service_id", "spec_sha256", name="uq_openapi_specs_service_sha"),
        CheckConstraint("spec_format IN ('yaml', 'json')", name="spec_format"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    service_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("api_services.id", ondelete="RESTRICT"), nullable=False
    )
    version: Mapped[str] = mapped_column(String(40), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    spec_format: Mapped[str] = mapped_column(String(8), nullable=False)
    spec_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_spec: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    default_sunset_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class SpecOperation(Base):
    __tablename__ = "spec_operations"
    __table_args__ = (
        UniqueConstraint("spec_id", "method", "path_template", name="uq_spec_ops_spec_method_path"),
        Index("ix_spec_ops_service_method", "service_id", "method"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    spec_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("openapi_specs.id", ondelete="CASCADE"), nullable=False
    )
    service_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("api_services.id", ondelete="RESTRICT"), nullable=False
    )
    method: Mapped[str] = mapped_column(String(10), nullable=False)
    path_template: Mapped[str] = mapped_column(String(256), nullable=False)
    operation_id: Mapped[str | None] = mapped_column(String(160), nullable=True)
    is_deprecated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    sunset_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    requires_auth: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_public: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    allowed_query_params: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    expected_statuses: Mapped[list[int]] = mapped_column(JSONB, nullable=False, default=list)
    tags: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)


class ApiEndpoint(Base):
    __tablename__ = "api_endpoints"
    __table_args__ = (
        UniqueConstraint(
            "service_id", "method", "path_template", name="uq_endpoints_service_method_path"
        ),
        CheckConstraint("risk_score BETWEEN 0 AND 100", name="risk_score_bounds"),
        Index("ix_endpoints_classification_risk", "classification", "risk_score"),
        Index("ix_endpoints_last_seen", "last_seen_at"),
        Index("ix_endpoints_enforcement", "enforcement_state"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    service_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("api_services.id", ondelete="RESTRICT"), nullable=False
    )
    method: Mapped[str] = mapped_column(String(10), nullable=False)
    path_template: Mapped[str] = mapped_column(String(256), nullable=False)
    classification: Mapped[ApiClassification] = mapped_column(
        Enum(ApiClassification, name="api_classification"),
        nullable=False,
        default=ApiClassification.SHADOW,
    )
    classification_override: Mapped[ApiClassification | None] = mapped_column(
        Enum(ApiClassification, name="api_classification"), nullable=True
    )
    risk_score: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    risk_breakdown: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    severity: Mapped[RiskSeverity] = mapped_column(
        Enum(RiskSeverity, name="risk_severity"), nullable=False, default=RiskSeverity.LOW
    )
    enforcement_state: Mapped[EnforcementState] = mapped_column(
        Enum(EnforcementState, name="enforcement_state"),
        nullable=False,
        default=EnforcementState.MONITOR,
    )
    is_allowlisted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    allowlist_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    matched_spec_operation_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("spec_operations.id", ondelete="SET NULL"), nullable=True
    )
    auth_seen_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    unauth_2xx_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    total_requests: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    error_4xx_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    error_5xx_count: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    observed_query_keys: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    observed_status_codes: Mapped[dict[str, int]] = mapped_column(
        JSONB, nullable=False, default=dict
    )
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_active_before_dormancy_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    sunset_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    owner_team: Mapped[str | None] = mapped_column(String(80), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class TelemetryEvent(Base):
    __tablename__ = "telemetry_events"
    __table_args__ = (
        CheckConstraint("latency_ms >= 0", name="latency_non_negative"),
        Index("ix_telemetry_observed_at", "observed_at"),
        Index("ix_telemetry_endpoint_time", "endpoint_id", "observed_at"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    service_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("api_services.id", ondelete="RESTRICT"), nullable=False
    )
    endpoint_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("api_endpoints.id", ondelete="SET NULL"), nullable=True
    )
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    method: Mapped[str] = mapped_column(String(10), nullable=False)
    raw_path_sanitized: Mapped[str] = mapped_column(String(256), nullable=False)
    normalized_path: Mapped[str] = mapped_column(String(256), nullable=False)
    status_code: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    client_ip_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    user_agent_truncated: Mapped[str | None] = mapped_column(String(160), nullable=True)
    auth_present: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    auth_scheme: Mapped[str | None] = mapped_column(String(24), nullable=True)
    query_param_keys: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, default=list)
    response_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    is_tls: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    matched_kong_route: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_probe: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    double_encoded_flag: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    blocked_by_policy: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class EndpointMetricHourly(Base):
    __tablename__ = "endpoint_metrics_hourly"

    endpoint_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("api_endpoints.id", ondelete="CASCADE"),
        primary_key=True,
    )
    bucket_hour: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    request_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    unauth_2xx_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status_2xx: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status_4xx: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status_5xx: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    avg_latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    p95_latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    blocked_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class Anomaly(Base):
    __tablename__ = "anomalies"
    __table_args__ = (
        Index(
            "uq_anomalies_open_dedup",
            "dedup_key",
            unique=True,
            postgresql_where=text("status IN ('OPEN', 'INVESTIGATING')"),
        ),
        Index("ix_anomalies_status_severity", "status", "severity", "last_detected_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    endpoint_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("api_endpoints.id", ondelete="CASCADE"), nullable=True
    )
    service_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("api_services.id", ondelete="RESTRICT"), nullable=False
    )
    anomaly_type: Mapped[AnomalyType] = mapped_column(
        Enum(AnomalyType, name="anomaly_type"), nullable=False
    )
    severity: Mapped[RiskSeverity] = mapped_column(
        Enum(RiskSeverity, name="risk_severity"), nullable=False
    )
    status: Mapped[AnomalyStatus] = mapped_column(
        Enum(AnomalyStatus, name="anomaly_status"), nullable=False, default=AnomalyStatus.OPEN
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    dedup_key: Mapped[str] = mapped_column(String(200), nullable=False)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    last_detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    assigned_to: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    resolution_notes: Mapped[str | None] = mapped_column(Text, nullable=True)


class KongPolicy(Base):
    __tablename__ = "kong_policies"
    __table_args__ = (
        Index("ix_policies_status_expires", "status", "expires_at"),
        Index("ix_policies_endpoint", "endpoint_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    endpoint_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("api_endpoints.id", ondelete="RESTRICT"), nullable=False
    )
    action: Mapped[PolicyAction] = mapped_column(
        Enum(PolicyAction, name="policy_action"), nullable=False
    )
    kong_route_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    kong_plugin_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    desired_config: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    previous_snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    status: Mapped[PolicyStatus] = mapped_column(
        Enum(PolicyStatus, name="policy_status"), nullable=False
    )
    sync_state: Mapped[SyncState] = mapped_column(
        Enum(SyncState, name="sync_state"), nullable=False, default=SyncState.SYNCED
    )
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    triggered_by: Mapped[PolicyTrigger] = mapped_column(
        Enum(PolicyTrigger, name="policy_trigger"), nullable=False
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rolled_back_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ProtectedAllowlist(Base):
    __tablename__ = "protected_allowlist"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    service_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("api_services.id", ondelete="CASCADE"), nullable=True
    )
    method: Mapped[str | None] = mapped_column(String(10), nullable=True)
    path_pattern: Mapped[str] = mapped_column(String(256), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class PlatformSetting(Base):
    __tablename__ = "platform_settings"

    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        CheckConstraint(
            "actor_type IN ('USER', 'SYSTEM', 'WEBHOOK', 'TELEMETRY')", name="actor_type"
        ),
        Index("ix_audit_logs_action_time", "action", "created_at"),
    )

    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), nullable=False, unique=True, default=uuid.uuid4
    )
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    target_type: Mapped[str] = mapped_column(String(40), nullable=False)
    target_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, default=dict
    )
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class WebhookClient(Base):
    __tablename__ = "webhook_clients"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    service_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("api_services.id", ondelete="CASCADE"), nullable=False
    )
    secret_prefix: Mapped[str] = mapped_column(String(12), nullable=False)
    secret_ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    scopes: Mapped[list[str]] = mapped_column(
        ARRAY(Text), nullable=False, default=lambda: ["specs:write"]
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class JobQueue(Base):
    __tablename__ = "job_queue"
    __table_args__ = (
        Index(
            "ix_job_queue_pending",
            "run_after",
            postgresql_where=text("status = 'PENDING'"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    job_type: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    status: Mapped[JobStatus] = mapped_column(
        Enum(JobStatus, name="job_status"), nullable=False, default=JobStatus.PENDING
    )
    attempts: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(SmallInteger, nullable=False, default=5)
    run_after: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    locked_by: Mapped[str | None] = mapped_column(String(80), nullable=True)
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
