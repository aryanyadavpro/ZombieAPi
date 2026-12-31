"""Strict Pydantic v2 request/response schemas (extra='forbid' on all mutating inputs)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.db.models.enums import (
    AnomalyStatus,
    AnomalyType,
    ApiClassification,
    EnforcementMode,
    EnforcementState,
    EnvTier,
    PolicyAction,
    PolicyStatus,
    PolicyTrigger,
    RiskSeverity,
    SyncState,
    UserRole,
)


class StrictInput(BaseModel):
    """Base model forbidding unexpected fields to prevent mass assignment (API3:2023)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# --- Pagination ---
class PageMeta(BaseModel):
    page: int
    page_size: int
    total: int


# --- Auth & Users ---
class LoginRequest(StrictInput):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class RefreshRequest(StrictInput):
    refresh_token: str = Field(min_length=20, max_length=256)


class LogoutRequest(StrictInput):
    refresh_token: str | None = Field(default=None, max_length=256)


class UserPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    full_name: str
    role: UserRole
    owner_team: str | None
    is_active: bool
    created_at: datetime


class AuthTokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105 - OAuth2 token type literal, not a secret
    expires_in: int
    user: UserPublic


class UserCreateRequest(StrictInput):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=12, max_length=256)
    role: UserRole = UserRole.VIEWER
    owner_team: str | None = Field(default=None, max_length=80)


class UserUpdateRequest(StrictInput):
    full_name: str | None = Field(default=None, min_length=2, max_length=120)
    role: UserRole | None = None
    owner_team: str | None = Field(default=None, max_length=80)
    is_active: bool | None = None


# --- Endpoints ---
class EndpointSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    service_id: uuid.UUID
    method: str
    path_template: str
    classification: ApiClassification
    risk_score: int
    severity: RiskSeverity
    enforcement_state: EnforcementState
    is_allowlisted: bool
    total_requests: int
    unauth_2xx_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    sunset_at: datetime | None
    owner_team: str | None
    version: int


class EndpointDetail(EndpointSummary):
    classification_override: ApiClassification | None
    risk_breakdown: dict[str, Any]
    allowlist_reason: str | None
    auth_seen_count: int
    error_4xx_count: int
    error_5xx_count: int
    observed_query_keys: list[str]
    observed_status_codes: dict[str, int]
    notes: str | None
    matched_spec_operation_id: uuid.UUID | None


class EndpointListResponse(BaseModel):
    items: list[EndpointSummary]
    meta: PageMeta


class EndpointUpdateRequest(StrictInput):
    version: int = Field(ge=1)
    owner_team: str | None = Field(default=None, max_length=80)
    notes: str | None = Field(default=None, max_length=2000)
    classification_override: ApiClassification | None = None
    sunset_at: datetime | None = None


class EndpointAllowlistRequest(StrictInput):
    reason: str = Field(min_length=5, max_length=500)
    version: int = Field(ge=1)


# --- Anomalies ---
class AnomalyPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    endpoint_id: uuid.UUID | None
    service_id: uuid.UUID
    anomaly_type: AnomalyType
    severity: RiskSeverity
    status: AnomalyStatus
    title: str
    description: str
    evidence: dict[str, Any]
    occurrence_count: int
    first_detected_at: datetime
    last_detected_at: datetime
    resolved_at: datetime | None
    assigned_to: uuid.UUID | None
    resolution_notes: str | None


class AnomalyListResponse(BaseModel):
    items: list[AnomalyPublic]
    meta: PageMeta


class AnomalyUpdateRequest(StrictInput):
    status: AnomalyStatus | None = None
    assigned_to: uuid.UUID | None = None
    resolution_notes: str | None = Field(default=None, max_length=2000)


class AnomalyEscalateRequest(StrictInput):
    action: PolicyAction = PolicyAction.QUARANTINE
    reason: str = Field(min_length=5, max_length=500)
    ttl_hours: int = Field(default=24, ge=0, le=720)


# --- Policies & Allowlist ---
class PolicyPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    endpoint_id: uuid.UUID
    action: PolicyAction
    status: PolicyStatus
    sync_state: SyncState
    reason: str
    triggered_by: PolicyTrigger
    desired_config: dict[str, Any]
    created_by: uuid.UUID | None
    approved_by: uuid.UUID | None
    expires_at: datetime | None
    applied_at: datetime | None
    rolled_back_at: datetime | None
    last_synced_at: datetime | None
    created_at: datetime


class PolicyListResponse(BaseModel):
    items: list[PolicyPublic]
    meta: PageMeta


class PolicyCreateRequest(StrictInput):
    endpoint_id: uuid.UUID
    action: PolicyAction
    reason: str = Field(min_length=5, max_length=500)
    ttl_hours: int = Field(default=24, ge=0, le=720)
    config_overrides: dict[str, Any] | None = None


class PolicyRollbackRequest(StrictInput):
    reason: str = Field(default="manual_rollback", min_length=3, max_length=500)


class AllowlistRuleCreateRequest(StrictInput):
    service_id: uuid.UUID | None = None
    method: str | None = Field(default=None, max_length=10)
    path_pattern: str = Field(min_length=1, max_length=256)
    reason: str = Field(min_length=5, max_length=500)


class AllowlistRulePublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    service_id: uuid.UUID | None
    method: str | None
    path_pattern: str
    reason: str
    created_at: datetime


# --- Specs & Webhooks ---
class SpecSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    service_id: uuid.UUID
    version: str
    title: str
    spec_format: str
    spec_sha256: str
    default_sunset_at: datetime | None
    is_active: bool
    created_at: datetime


class SpecImportUrlRequest(StrictInput):
    service_id: uuid.UUID
    url: str = Field(min_length=8, max_length=2048)


class WebhookCreateRequest(StrictInput):
    name: str = Field(min_length=2, max_length=100)
    service_id: uuid.UUID


class WebhookCreatedResponse(BaseModel):
    id: uuid.UUID
    name: str
    service_id: uuid.UUID
    secret_prefix: str
    webhook_secret: str  # Returned ONCE on creation/rotation only.


class WebhookClientPublic(BaseModel):
    """Public webhook client representation (never exposes ciphertext or raw secret)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    service_id: uuid.UUID
    secret_prefix: str
    scopes: list[str]
    is_active: bool
    last_used_at: datetime | None
    created_at: datetime


class SpecOperationPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    method: str
    path_template: str
    operation_id: str | None
    is_deprecated: bool
    sunset_at: datetime | None
    requires_auth: bool
    is_public: bool
    allowed_query_params: list[str]
    expected_statuses: list[int]
    tags: list[str]


class SpecDetailResponse(BaseModel):
    spec: SpecSummary
    operations: list[SpecOperationPublic]


class TimelinePoint(BaseModel):
    bucket_hour: str
    request_count: int
    unauth_2xx_count: int
    blocked_count: int


# --- Audit & Settings ---
class AuditLogPublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    seq: int
    id: uuid.UUID
    actor_user_id: uuid.UUID | None
    actor_type: str
    action: str
    target_type: str
    target_id: str | None
    request_id: str | None
    metadata_json: dict[str, Any]
    prev_hash: str
    entry_hash: str
    created_at: datetime


class AuditListResponse(BaseModel):
    items: list[AuditLogPublic]
    meta: PageMeta


class AuditVerifyResponse(BaseModel):
    valid: bool
    checked_count: int
    last_seq: int | None
    last_hash: str | None
    broken_at_seq: int | None
    reason: str | None


class SettingsUpdateRequest(StrictInput):
    enforcement_mode: EnforcementMode | None = None
    auto_quarantine_risk_threshold: int | None = Field(default=None, ge=50, le=100)
    auto_quarantine_max_per_hour: int | None = Field(default=None, ge=1, le=100)
    auto_quarantine_max_traffic_pct: int | None = Field(default=None, ge=1, le=100)
    auto_quarantine_min_hits: int | None = Field(default=None, ge=1, le=1000)
    orphan_stale_days: int | None = Field(default=None, ge=1, le=730)
    telemetry_retention_days: int | None = Field(default=None, ge=1, le=365)


class ServicePublic(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    kong_service_id: str | None = None
    name: str
    host: str
    environment: str
    owner_team: str | None
    is_active: bool
    is_kong_active: bool = False


class ServiceCreateRequest(StrictInput):
    name: str = Field(min_length=2, max_length=60, pattern=r"^[a-z0-9][a-z0-9-]*$")
    upstream_url: str = Field(min_length=8, max_length=512)
    environment: EnvTier = EnvTier.PROD
    owner_team: str | None = Field(default=None, max_length=80)
    activate: bool = True


class ServiceProbeRequest(StrictInput):
    paths: list[str] = Field(min_length=1, max_length=20)


class ProbePathResult(BaseModel):
    path: str
    status_code: int
    latency_ms: int
    error: str | None = None
