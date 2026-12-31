"""Initial schema for Zombie API Discovery & Defence Platform (15 tables).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2027-01-01 00:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

user_role = postgresql.ENUM("ADMIN", "SECURITY_ANALYST", "DEVELOPER", "VIEWER", name="user_role", create_type=False)
env_tier = postgresql.ENUM("prod", "staging", "dev", name="env_tier", create_type=False)
api_classification = postgresql.ENUM(
    "DOCUMENTED", "SHADOW", "DEPRECATED", "ZOMBIE", "ORPHAN", "PROBE_NOISE", "ALLOWLISTED",
    name="api_classification",
    create_type=False,
)
risk_severity = postgresql.ENUM("LOW", "MEDIUM", "HIGH", "CRITICAL", name="risk_severity", create_type=False)
enforcement_state = postgresql.ENUM(
    "MONITOR", "DEPRECATION_HEADERS", "RATE_LIMITED", "IP_RESTRICTED", "QUARANTINED", "ALLOWLISTED",
    name="enforcement_state",
    create_type=False,
)
policy_action = postgresql.ENUM(
    "MONITOR", "DEPRECATION_HEADERS", "RATE_LIMIT", "IP_ALLOWLIST", "QUARANTINE",
    name="policy_action",
    create_type=False,
)
policy_status = postgresql.ENUM(
    "PENDING_APPROVAL", "ACTIVE", "DRY_RUN", "FAILED", "ROLLED_BACK", "EXPIRED",
    name="policy_status",
    create_type=False,
)
sync_state = postgresql.ENUM("SYNCED", "DRIFT_DETECTED", "SYNC_ERROR", name="sync_state", create_type=False)
policy_trigger = postgresql.ENUM("MANUAL", "AUTO_RULE", "APPROVAL", name="policy_trigger", create_type=False)
anomaly_type = postgresql.ENUM(
    "ZOMBIE_REACTIVATION", "SHADOW_DISCOVERED", "UNAUTH_2XX_ACCESS",
    "SPEC_METHOD_DRIFT", "SPEC_PARAM_DRIFT", "TRAFFIC_SPIKE",
    "AUTH_FAILURE_BURST", "DOUBLE_ENCODING_ATTEMPT", "KONG_POLICY_DRIFT", "PROBE_STORM",
    name="anomaly_type",
    create_type=False,
)
anomaly_status = postgresql.ENUM(
    "OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE", name="anomaly_status", create_type=False
)
job_status = postgresql.ENUM("PENDING", "RUNNING", "DONE", "FAILED", name="job_status", create_type=False)


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto")

    bind = op.get_bind()
    for enum_obj in (
        user_role, env_tier, api_classification, risk_severity, enforcement_state,
        policy_action, policy_status, sync_state, policy_trigger, anomaly_type,
        anomaly_status, job_status,
    ):
        enum_obj.create(bind, checkfirst=True)

    op.create_table(
        "users",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("email", sa.String(255), nullable=False, unique=True),
        sa.Column("full_name", sa.String(120), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("role", user_role, nullable=False, server_default="VIEWER"),
        sa.Column("owner_team", sa.String(80), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("mfa_enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("failed_login_count", sa.SmallInteger(), nullable=False, server_default="0"),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    op.create_table(
        "refresh_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True),
        sa.Column("family_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("replaced_by_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("refresh_tokens.id"), nullable=True),
        sa.Column("ip_hash", sa.String(64), nullable=True),
        sa.Column("user_agent", sa.String(256), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_refresh_tokens_family", "refresh_tokens", ["family_id"])
    op.create_index(
        "ix_refresh_tokens_user_active",
        "refresh_tokens",
        ["user_id"],
        postgresql_where=sa.text("revoked_at IS NULL"),
    )

    op.create_table(
        "api_services",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("kong_service_id", sa.String(64), nullable=True, unique=True),
        sa.Column("name", sa.String(100), nullable=False, unique=True),
        sa.Column("host", sa.String(255), nullable=False),
        sa.Column("environment", env_tier, nullable=False, server_default="prod"),
        sa.Column("owner_team", sa.String(80), nullable=True),
        sa.Column("probe_count_window", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    op.create_table(
        "openapi_specs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("service_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("api_services.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("version", sa.String(40), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("spec_format", sa.String(8), nullable=False),
        sa.Column("spec_sha256", sa.String(64), nullable=False),
        sa.Column("raw_spec", postgresql.JSONB(), nullable=False),
        sa.Column("default_sunset_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("uploaded_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("service_id", "spec_sha256", name="uq_openapi_specs_service_sha"),
        sa.CheckConstraint("spec_format IN ('yaml', 'json')", name="spec_format"),
    )

    op.create_table(
        "spec_operations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("spec_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("openapi_specs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("service_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("api_services.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("method", sa.String(10), nullable=False),
        sa.Column("path_template", sa.String(256), nullable=False),
        sa.Column("operation_id", sa.String(160), nullable=True),
        sa.Column("is_deprecated", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("sunset_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("requires_auth", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("is_public", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("allowed_query_params", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("expected_statuses", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("tags", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.UniqueConstraint("spec_id", "method", "path_template", name="uq_spec_ops_spec_method_path"),
    )
    op.create_index("ix_spec_ops_service_method", "spec_operations", ["service_id", "method"])

    op.create_table(
        "api_endpoints",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("service_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("api_services.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("method", sa.String(10), nullable=False),
        sa.Column("path_template", sa.String(256), nullable=False),
        sa.Column("classification", api_classification, nullable=False, server_default="SHADOW"),
        sa.Column("classification_override", api_classification, nullable=True),
        sa.Column("risk_score", sa.SmallInteger(), nullable=False, server_default="0"),
        sa.Column("risk_breakdown", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("severity", risk_severity, nullable=False, server_default="LOW"),
        sa.Column("enforcement_state", enforcement_state, nullable=False, server_default="MONITOR"),
        sa.Column("is_allowlisted", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("allowlist_reason", sa.Text(), nullable=True),
        sa.Column("matched_spec_operation_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("spec_operations.id", ondelete="SET NULL"), nullable=True),
        sa.Column("auth_seen_count", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("unauth_2xx_count", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("total_requests", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("error_4xx_count", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("error_5xx_count", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("observed_query_keys", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("observed_status_codes", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_active_before_dormancy_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sunset_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("owner_team", sa.String(80), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("service_id", "method", "path_template", name="uq_endpoints_service_method_path"),
        sa.CheckConstraint("risk_score BETWEEN 0 AND 100", name="risk_score_bounds"),
    )
    op.create_index("ix_endpoints_classification_risk", "api_endpoints", ["classification", sa.text("risk_score DESC")])
    op.create_index("ix_endpoints_last_seen", "api_endpoints", [sa.text("last_seen_at DESC")])
    op.create_index("ix_endpoints_enforcement", "api_endpoints", ["enforcement_state"])

    op.create_table(
        "telemetry_events",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("service_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("api_services.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("endpoint_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("api_endpoints.id", ondelete="SET NULL"), nullable=True),
        sa.Column("request_id", sa.String(64), nullable=True),
        sa.Column("method", sa.String(10), nullable=False),
        sa.Column("raw_path_sanitized", sa.String(256), nullable=False),
        sa.Column("normalized_path", sa.String(256), nullable=False),
        sa.Column("status_code", sa.SmallInteger(), nullable=False),
        sa.Column("latency_ms", sa.Integer(), nullable=False),
        sa.Column("client_ip_hash", sa.String(64), nullable=False),
        sa.Column("user_agent_truncated", sa.String(160), nullable=True),
        sa.Column("auth_present", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("auth_scheme", sa.String(24), nullable=True),
        sa.Column("query_param_keys", postgresql.ARRAY(sa.Text()), nullable=False, server_default=sa.text("'{}'")),
        sa.Column("response_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("is_tls", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("matched_kong_route", sa.String(128), nullable=True),
        sa.Column("is_probe", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("double_encoded_flag", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("blocked_by_policy", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.CheckConstraint("latency_ms >= 0", name="latency_non_negative"),
    )
    op.create_index("ix_telemetry_observed_at", "telemetry_events", [sa.text("observed_at DESC")])
    op.create_index("ix_telemetry_endpoint_time", "telemetry_events", ["endpoint_id", sa.text("observed_at DESC")])

    op.create_table(
        "endpoint_metrics_hourly",
        sa.Column("endpoint_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("api_endpoints.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("bucket_hour", sa.DateTime(timezone=True), primary_key=True),
        sa.Column("request_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("unauth_2xx_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("status_2xx", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("status_4xx", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("status_5xx", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("avg_latency_ms", sa.Float(), nullable=False, server_default="0"),
        sa.Column("p95_latency_ms", sa.Float(), nullable=False, server_default="0"),
        sa.Column("blocked_count", sa.Integer(), nullable=False, server_default="0"),
    )

    op.create_table(
        "anomalies",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("endpoint_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("api_endpoints.id", ondelete="CASCADE"), nullable=True),
        sa.Column("service_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("api_services.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("anomaly_type", anomaly_type, nullable=False),
        sa.Column("severity", risk_severity, nullable=False),
        sa.Column("status", anomaly_status, nullable=False, server_default="OPEN"),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("evidence", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("dedup_key", sa.String(200), nullable=False),
        sa.Column("occurrence_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("first_detected_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_detected_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("assigned_to", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("resolution_notes", sa.Text(), nullable=True),
    )
    op.create_index(
        "uq_anomalies_open_dedup",
        "anomalies",
        ["dedup_key"],
        unique=True,
        postgresql_where=sa.text("status IN ('OPEN', 'INVESTIGATING')"),
    )
    op.create_index("ix_anomalies_status_severity", "anomalies", ["status", "severity", sa.text("last_detected_at DESC")])

    op.create_table(
        "kong_policies",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("endpoint_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("api_endpoints.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("action", policy_action, nullable=False),
        sa.Column("kong_route_id", sa.String(64), nullable=True),
        sa.Column("kong_plugin_id", sa.String(64), nullable=True),
        sa.Column("desired_config", postgresql.JSONB(), nullable=False),
        sa.Column("previous_snapshot", postgresql.JSONB(), nullable=True),
        sa.Column("status", policy_status, nullable=False),
        sa.Column("sync_state", sync_state, nullable=False, server_default="SYNCED"),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("triggered_by", policy_trigger, nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("approved_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("applied_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("rolled_back_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_policies_status_expires", "kong_policies", ["status", "expires_at"])
    op.create_index("ix_policies_endpoint", "kong_policies", ["endpoint_id", sa.text("created_at DESC")])

    op.create_table(
        "protected_allowlist",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("service_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("api_services.id", ondelete="CASCADE"), nullable=True),
        sa.Column("method", sa.String(10), nullable=True),
        sa.Column("path_pattern", sa.String(256), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    op.create_table(
        "platform_settings",
        sa.Column("key", sa.String(80), primary_key=True),
        sa.Column("value", postgresql.JSONB(), nullable=False),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    op.create_table(
        "audit_logs",
        sa.Column("seq", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False, unique=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("actor_type", sa.String(16), nullable=False),
        sa.Column("actor_ip_hash", sa.String(64), nullable=True),
        sa.Column("action", sa.String(80), nullable=False),
        sa.Column("target_type", sa.String(40), nullable=False),
        sa.Column("target_id", sa.String(128), nullable=True),
        sa.Column("request_id", sa.String(64), nullable=True),
        sa.Column("metadata", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("prev_hash", sa.String(64), nullable=False),
        sa.Column("entry_hash", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("actor_type IN ('USER', 'SYSTEM', 'WEBHOOK', 'TELEMETRY')", name="actor_type"),
    )
    op.create_index("ix_audit_logs_action_time", "audit_logs", ["action", sa.text("created_at DESC")])

    # Enforce append-only immutability on audit_logs for the runtime DB role.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'zombieapi_app') THEN
                REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM zombieapi_app;
                GRANT SELECT, INSERT ON audit_logs TO zombieapi_app;
            END IF;
        END $$;
        """
    )

    op.create_table(
        "webhook_clients",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("name", sa.String(100), nullable=False, unique=True),
        sa.Column("service_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("api_services.id", ondelete="CASCADE"), nullable=False),
        sa.Column("secret_prefix", sa.String(12), nullable=False),
        sa.Column("secret_ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("scopes", postgresql.ARRAY(sa.Text()), nullable=False, server_default=sa.text("ARRAY['specs:write']")),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )

    op.create_table(
        "job_queue",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("job_type", sa.String(64), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("status", job_status, nullable=False, server_default="PENDING"),
        sa.Column("attempts", sa.SmallInteger(), nullable=False, server_default="0"),
        sa.Column("max_attempts", sa.SmallInteger(), nullable=False, server_default="5"),
        sa.Column("run_after", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("locked_by", sa.String(80), nullable=True),
        sa.Column("locked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index(
        "ix_job_queue_pending",
        "job_queue",
        ["run_after"],
        postgresql_where=sa.text("status = 'PENDING'"),
    )


def downgrade() -> None:
    for table in (
        "job_queue", "webhook_clients", "audit_logs", "platform_settings",
        "protected_allowlist", "kong_policies", "anomalies", "endpoint_metrics_hourly",
        "telemetry_events", "api_endpoints", "spec_operations", "openapi_specs",
        "api_services", "refresh_tokens", "users",
    ):
        op.drop_table(table)

    bind = op.get_bind()
    for enum_obj in (
        job_status, anomaly_status, anomaly_type, policy_trigger, sync_state,
        policy_status, policy_action, enforcement_state, risk_severity,
        api_classification, env_tier, user_role,
    ):
        enum_obj.drop(bind, checkfirst=True)
