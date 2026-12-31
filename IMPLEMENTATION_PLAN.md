# IMPLEMENTATION_PLAN.md — Detailed Engineering & Security Build Plan

> **Audience:** Engineers and coding agents implementing the **Zombie API Discovery & Defence Platform**.
> **Companion docs:** [CONTEXT.md](./CONTEXT.md) · [AGENTS.md](./AGENTS.md) · [STEPS.md](./STEPS.md) · [README.md](./README.md)

---

## 1. Architecture & Data-Flow Diagrams

### 1.1 Discovery → Classification → Anomaly Triage → Quarantine Sequence

```mermaid
sequenceDiagram
    autonumber
    participant C as Client / Attacker
    participant K as Kong Gateway (:8000)
    participant U as Upstream API
    participant T as FastAPI Telemetry (/internal/v1/telemetry/kong)
    participant P as PostgreSQL (zombieapi)
    participant W as Background Worker
    participant UI as Next.js Dashboard (BFF + SSE)

    C->>K: GET /api/v1/orders/42 (no Auth header)
    K->>U: Proxy request (matched service or catch-all route)
    U-->>K: 200 OK (deprecated v1 still live!)
    K-->>C: 200 OK
    K->>T: Async batch POST http-log (metadata only + X-Telemetry-Token)
    T->>T: Verify token (compare_digest), strip disallowed keys, HMAC-hash IP
    T->>T: Normalize path -> /api/v1/orders/{id} (preserve v1)
    T->>P: Insert telemetry_events & enqueue/bump endpoint counters
    W->>P: Claim sweep job (FOR UPDATE SKIP LOCKED)
    W->>W: Match spec_operations -> ZOMBIE (past sunset_at)
    W->>W: Compute risk_score (35+25+10+0+10 = 80 CRITICAL)
    W->>W: Detect ZOMBIE_REACTIVATION + UNAUTH_2XX_ACCESS
    W->>P: Upsert api_endpoints, anomalies, audit_logs (hash-chained)
    W->>P: NOTIFY dashboard_events (JSON payload)
    P-->>UI: SSE push via FastAPI -> Next.js BFF
    alt Enforcement Mode = SEMI_AUTO
        W->>P: Insert kong_policies (status=PENDING_APPROVAL)
        UI->>T: Analyst POST /api/v1/policies/{id}/approve (Cookie + CSRF check)
    else Enforcement Mode = AUTO_ENFORCE (all guardrails pass)
        W->>W: Check allowlist, confidence, circuit breakers
    end
    T->>K: Admin API (:8001 internal) create scoped route + request-termination (410 Gone)
    T->>P: Save previous_snapshot, status=ACTIVE, sync_state=SYNCED, append audit_logs
    C->>K: GET /api/v1/orders/99
    K-->>C: 410 Gone {"error":"endpoint_quarantined","reference_id":"..."}
```

### 1.2 Entity-Relationship Diagram (PostgreSQL `zombieapi` Database)

```mermaid
erDiagram
    users ||--o{ refresh_tokens : holds
    users ||--o{ openapi_specs : uploads
    users ||--o{ anomalies : assigned
    users ||--o{ kong_policies : creates_or_approves
    users ||--o{ audit_logs : performs
    api_services ||--o{ openapi_specs : documents
    api_services ||--o{ api_endpoints : exposes
    api_services ||--o{ telemetry_events : emits
    api_services ||--o{ protected_allowlist : scopes
    api_services ||--o{ webhook_clients : authorizes
    openapi_specs ||--o{ spec_operations : defines
    spec_operations |o--o{ api_endpoints : matches
    api_endpoints ||--o{ telemetry_events : aggregates
    api_endpoints ||--o{ endpoint_metrics_hourly : rolls_up
    api_endpoints ||--o{ anomalies : triggers
    api_endpoints ||--o{ kong_policies : enforced_by
```

---

## 2. Database Design & Hardening (`PostgreSQL 16`)

### 2.1 Logical Databases & Least-Privilege Roles (`infra/postgres/init/01-init-dbs-and-roles.sh`)

Never share a database or superuser role across Kong, Alembic migrations, and the runtime FastAPI app:

| Database | Role | Privileges | Used By |
| --- | --- | --- | --- |
| `kong` | `kong_user` | Owner of `kong` DB only; no access to `zombieapi` | Kong Gateway migrations & runtime |
| `zombieapi` | `zombieapi_migrator` | DDL owner of `public` schema in `zombieapi` | Alembic migrations (init container / CI deploy step only) |
| `zombieapi` | `zombieapi_app` | `CONNECT`, `USAGE` on schema; `SELECT, INSERT, UPDATE, DELETE` on app tables; **`SELECT, INSERT` ONLY on `audit_logs`** (`UPDATE, DELETE, TRUNCATE` revoked!); `USAGE, SELECT` on sequences | `inspection-engine` and `worker` runtime |

> [!IMPORTANT]
> Run `01-init-dbs-and-roles.sh` via the PostgreSQL `/docker-entrypoint-initdb.d/` hook so role passwords are read from environment secrets, never committed literals.

### 2.2 Core DDL Schema (`zombieapi` DB — implemented via Alembic)

```sql
-- Enums
CREATE TYPE user_role AS ENUM ('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER', 'VIEWER');
CREATE TYPE env_tier AS ENUM ('prod', 'staging', 'dev');
CREATE TYPE api_classification AS ENUM (
    'DOCUMENTED', 'SHADOW', 'DEPRECATED', 'ZOMBIE', 'ORPHAN', 'PROBE_NOISE', 'ALLOWLISTED'
);
CREATE TYPE risk_severity AS ENUM ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL');
CREATE TYPE enforcement_state AS ENUM (
    'MONITOR', 'DEPRECATION_HEADERS', 'RATE_LIMITED', 'IP_RESTRICTED', 'QUARANTINED', 'ALLOWLISTED'
);
CREATE TYPE policy_action AS ENUM (
    'MONITOR', 'DEPRECATION_HEADERS', 'RATE_LIMIT', 'IP_ALLOWLIST', 'QUARANTINE'
);
CREATE TYPE policy_status AS ENUM (
    'PENDING_APPROVAL', 'ACTIVE', 'DRY_RUN', 'FAILED', 'ROLLED_BACK', 'EXPIRED'
);
CREATE TYPE sync_state AS ENUM ('SYNCED', 'DRIFT_DETECTED', 'SYNC_ERROR');
CREATE TYPE policy_trigger AS ENUM ('MANUAL', 'AUTO_RULE', 'APPROVAL');
CREATE TYPE anomaly_type AS ENUM (
    'ZOMBIE_REACTIVATION', 'SHADOW_DISCOVERED', 'UNAUTH_2XX_ACCESS',
    'SPEC_METHOD_DRIFT', 'SPEC_PARAM_DRIFT', 'TRAFFIC_SPIKE',
    'AUTH_FAILURE_BURST', 'DOUBLE_ENCODING_ATTEMPT', 'KONG_POLICY_DRIFT', 'PROBE_STORM'
);
CREATE TYPE anomaly_status AS ENUM ('OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE');
CREATE TYPE job_status AS ENUM ('PENDING', 'RUNNING', 'DONE', 'FAILED');

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Users & Auth
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) NOT NULL UNIQUE,
    full_name VARCHAR(120) NOT NULL,
    password_hash TEXT NOT NULL,
    role user_role NOT NULL DEFAULT 'VIEWER',
    owner_team VARCHAR(80),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    failed_login_count SMALLINT NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Rotating Refresh Tokens (family-based replay detection)
CREATE TABLE refresh_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash CHAR(64) NOT NULL UNIQUE,
    family_id UUID NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    replaced_by_id UUID REFERENCES refresh_tokens(id),
    ip_hash CHAR(64),
    user_agent VARCHAR(256),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_refresh_tokens_family ON refresh_tokens (family_id);
CREATE INDEX ix_refresh_tokens_user_active ON refresh_tokens (user_id) WHERE revoked_at IS NULL;

-- 3. Protected API Services
CREATE TABLE api_services (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kong_service_id VARCHAR(64) UNIQUE,
    name VARCHAR(100) NOT NULL UNIQUE,
    host VARCHAR(255) NOT NULL,
    environment env_tier NOT NULL DEFAULT 'prod',
    owner_team VARCHAR(80),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 4. OpenAPI Spec Registry
CREATE TABLE openapi_specs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    service_id UUID NOT NULL REFERENCES api_services(id) ON DELETE RESTRICT,
    version VARCHAR(40) NOT NULL,
    title VARCHAR(200) NOT NULL,
    spec_format VARCHAR(8) NOT NULL CHECK (spec_format IN ('yaml', 'json')),
    spec_sha256 CHAR(64) NOT NULL,
    raw_spec JSONB NOT NULL,
    default_sunset_at TIMESTAMPTZ,
    uploaded_by UUID REFERENCES users(id),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_openapi_specs_service_sha UNIQUE (service_id, spec_sha256)
);

-- 5. Flattened Spec Operations
CREATE TABLE spec_operations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    spec_id UUID NOT NULL REFERENCES openapi_specs(id) ON DELETE CASCADE,
    service_id UUID NOT NULL REFERENCES api_services(id) ON DELETE RESTRICT,
    method VARCHAR(10) NOT NULL,
    path_template VARCHAR(256) NOT NULL,
    operation_id VARCHAR(160),
    is_deprecated BOOLEAN NOT NULL DEFAULT FALSE,
    sunset_at TIMESTAMPTZ,
    requires_auth BOOLEAN NOT NULL DEFAULT TRUE,
    is_public BOOLEAN NOT NULL DEFAULT FALSE,
    allowed_query_params JSONB NOT NULL DEFAULT '[]'::jsonb,
    expected_statuses JSONB NOT NULL DEFAULT '[]'::jsonb,
    tags JSONB NOT NULL DEFAULT '[]'::jsonb,
    CONSTRAINT uq_spec_ops_spec_method_path UNIQUE (spec_id, method, path_template)
);
CREATE INDEX ix_spec_ops_service_method ON spec_operations (service_id, method);

-- 6. Discovered API Endpoint Inventory
CREATE TABLE api_endpoints (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    service_id UUID NOT NULL REFERENCES api_services(id) ON DELETE RESTRICT,
    method VARCHAR(10) NOT NULL,
    path_template VARCHAR(256) NOT NULL,
    classification api_classification NOT NULL DEFAULT 'SHADOW',
    classification_override api_classification,
    risk_score SMALLINT NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
    risk_breakdown JSONB NOT NULL DEFAULT '{}'::jsonb,
    severity risk_severity NOT NULL DEFAULT 'LOW',
    enforcement_state enforcement_state NOT NULL DEFAULT 'MONITOR',
    is_allowlisted BOOLEAN NOT NULL DEFAULT FALSE,
    allowlist_reason TEXT,
    matched_spec_operation_id UUID REFERENCES spec_operations(id) ON DELETE SET NULL,
    auth_seen_count BIGINT NOT NULL DEFAULT 0,
    unauth_2xx_count BIGINT NOT NULL DEFAULT 0,
    total_requests BIGINT NOT NULL DEFAULT 0,
    error_4xx_count BIGINT NOT NULL DEFAULT 0,
    error_5xx_count BIGINT NOT NULL DEFAULT 0,
    observed_query_keys JSONB NOT NULL DEFAULT '[]'::jsonb,
    observed_status_codes JSONB NOT NULL DEFAULT '{}'::jsonb,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_active_before_dormancy_at TIMESTAMPTZ,
    sunset_at TIMESTAMPTZ,
    owner_team VARCHAR(80),
    notes TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_endpoints_service_method_path UNIQUE (service_id, method, path_template)
);
CREATE INDEX ix_endpoints_classification_risk ON api_endpoints (classification, risk_score DESC);
CREATE INDEX ix_endpoints_last_seen ON api_endpoints (last_seen_at DESC);
CREATE INDEX ix_endpoints_enforcement ON api_endpoints (enforcement_state);

-- 7. Raw Metadata-Only Telemetry Events (retention-purged daily; partition by day at scale)
CREATE TABLE telemetry_events (
    id BIGSERIAL PRIMARY KEY,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    observed_at TIMESTAMPTZ NOT NULL,
    service_id UUID NOT NULL REFERENCES api_services(id) ON DELETE RESTRICT,
    endpoint_id UUID REFERENCES api_endpoints(id) ON DELETE SET NULL,
    request_id VARCHAR(64),
    method VARCHAR(10) NOT NULL,
    raw_path_sanitized VARCHAR(256) NOT NULL,
    normalized_path VARCHAR(256) NOT NULL,
    status_code SMALLINT NOT NULL,
    latency_ms INTEGER NOT NULL CHECK (latency_ms >= 0),
    client_ip_hash CHAR(64) NOT NULL,
    user_agent_truncated VARCHAR(160),
    auth_present BOOLEAN NOT NULL DEFAULT FALSE,
    auth_scheme VARCHAR(24),
    query_param_keys TEXT[] NOT NULL DEFAULT '{}',
    response_bytes INTEGER NOT NULL DEFAULT 0,
    is_tls BOOLEAN NOT NULL DEFAULT FALSE,
    matched_kong_route VARCHAR(128),
    is_probe BOOLEAN NOT NULL DEFAULT FALSE,
    double_encoded_flag BOOLEAN NOT NULL DEFAULT FALSE,
    blocked_by_policy BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX ix_telemetry_observed_at ON telemetry_events (observed_at DESC);
CREATE INDEX ix_telemetry_endpoint_time ON telemetry_events (endpoint_id, observed_at DESC);

-- 8. Hourly Rollups (long-term baseline for EWMA/z-score & charts)
CREATE TABLE endpoint_metrics_hourly (
    endpoint_id UUID NOT NULL REFERENCES api_endpoints(id) ON DELETE CASCADE,
    bucket_hour TIMESTAMPTZ NOT NULL,
    request_count INTEGER NOT NULL DEFAULT 0,
    unauth_2xx_count INTEGER NOT NULL DEFAULT 0,
    status_2xx INTEGER NOT NULL DEFAULT 0,
    status_4xx INTEGER NOT NULL DEFAULT 0,
    status_5xx INTEGER NOT NULL DEFAULT 0,
    avg_latency_ms REAL NOT NULL DEFAULT 0,
    p95_latency_ms REAL NOT NULL DEFAULT 0,
    blocked_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (endpoint_id, bucket_hour)
);

-- 9. Anomalies & Triage Queue
CREATE TABLE anomalies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id UUID REFERENCES api_endpoints(id) ON DELETE CASCADE,
    service_id UUID NOT NULL REFERENCES api_services(id) ON DELETE RESTRICT,
    anomaly_type anomaly_type NOT NULL,
    severity risk_severity NOT NULL,
    status anomaly_status NOT NULL DEFAULT 'OPEN',
    title VARCHAR(200) NOT NULL,
    description TEXT NOT NULL,
    evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
    dedup_key VARCHAR(200) NOT NULL,
    occurrence_count INTEGER NOT NULL DEFAULT 1,
    first_detected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_detected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at TIMESTAMPTZ,
    assigned_to UUID REFERENCES users(id),
    resolution_notes TEXT
);
CREATE UNIQUE INDEX uq_anomalies_open_dedup
    ON anomalies (dedup_key) WHERE status IN ('OPEN', 'INVESTIGATING');
CREATE INDEX ix_anomalies_status_severity ON anomalies (status, severity, last_detected_at DESC);

-- 10. Kong Enforcement Policies & Snapshots
CREATE TABLE kong_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    endpoint_id UUID NOT NULL REFERENCES api_endpoints(id) ON DELETE RESTRICT,
    action policy_action NOT NULL,
    kong_route_id VARCHAR(64),
    kong_plugin_id VARCHAR(64),
    desired_config JSONB NOT NULL,
    previous_snapshot JSONB,
    status policy_status NOT NULL,
    sync_state sync_state NOT NULL DEFAULT 'SYNCED',
    reason TEXT NOT NULL,
    triggered_by policy_trigger NOT NULL,
    created_by UUID REFERENCES users(id),
    approved_by UUID REFERENCES users(id),
    expires_at TIMESTAMPTZ,
    applied_at TIMESTAMPTZ,
    rolled_back_at TIMESTAMPTZ,
    last_synced_at TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_policies_status_expires ON kong_policies (status, expires_at);
CREATE INDEX ix_policies_endpoint ON kong_policies (endpoint_id, created_at DESC);

-- 11. Protected Allowlist (hard block against accidental auto-quarantine)
CREATE TABLE protected_allowlist (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    service_id UUID REFERENCES api_services(id) ON DELETE CASCADE,
    method VARCHAR(10),
    path_pattern VARCHAR(256) NOT NULL,
    reason TEXT NOT NULL,
    created_by UUID REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 12. Platform Settings
CREATE TABLE platform_settings (
    key VARCHAR(80) PRIMARY KEY,
    value JSONB NOT NULL,
    updated_by UUID REFERENCES users(id),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 13. Append-Only Hash-Chained Audit Logs
CREATE TABLE audit_logs (
    seq BIGSERIAL PRIMARY KEY,
    id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    actor_user_id UUID REFERENCES users(id),
    actor_type VARCHAR(16) NOT NULL CHECK (actor_type IN ('USER', 'SYSTEM', 'WEBHOOK', 'TELEMETRY')),
    actor_ip_hash CHAR(64),
    action VARCHAR(80) NOT NULL,
    target_type VARCHAR(40) NOT NULL,
    target_id VARCHAR(128),
    request_id VARCHAR(64),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_audit_logs_action_time ON audit_logs (action, created_at DESC);
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM zombieapi_app;

-- 14. CI/CD Webhook Clients (HMAC-SHA256 signed spec uploads)
CREATE TABLE webhook_clients (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(100) NOT NULL UNIQUE,
    service_id UUID NOT NULL REFERENCES api_services(id) ON DELETE CASCADE,
    secret_prefix VARCHAR(12) NOT NULL,
    secret_ciphertext BYTEA NOT NULL, -- AES-256-GCM / Fernet encrypted
    scopes TEXT[] NOT NULL DEFAULT ARRAY['specs:write'],
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 15. Durable Background Job Queue (Postgres FOR UPDATE SKIP LOCKED)
CREATE TABLE job_queue (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_type VARCHAR(64) NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    status job_status NOT NULL DEFAULT 'PENDING',
    attempts SMALLINT NOT NULL DEFAULT 0,
    max_attempts SMALLINT NOT NULL DEFAULT 5,
    run_after TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_by VARCHAR(80),
    locked_at TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ix_job_queue_pending ON job_queue (run_after) WHERE status = 'PENDING';
```

### 2.3 Tamper-Evident Audit Hash Chain Formula

To avoid race conditions on `prev_hash`, `core/audit.py` acquires a PostgreSQL transaction-scoped advisory lock (`SELECT pg_advisory_xact_lock(741852963)`) inside the insert transaction, reads the latest `entry_hash` (or 64 `'0'` chars for genesis row), and computes:

```python
canonical = json.dumps(
    {
        "prev_hash": prev_hash,
        "id": str(entry_id),
        "actor_user_id": str(actor_user_id) if actor_user_id else None,
        "actor_type": actor_type,
        "action": action,
        "target_type": target_type,
        "target_id": target_id,
        "metadata": redacted_metadata,
        "created_at": created_at.astimezone(timezone.utc).isoformat(),
    },
    sort_keys=True,
    separators=(",", ":"),
)
entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
```

`scripts/verify-audit-chain.py` and `GET /api/v1/audit/verify` stream rows ordered by `seq ASC`, recompute every `entry_hash`, verify `row.prev_hash == prior.entry_hash` and strictly sequential `seq`, and report the exact broken sequence number if tampering occurred.

> [!TIP]
> For production hardening against a compromised DB superuser, periodically ship the latest `(seq, entry_hash)` root digest to external WORM storage (e.g., S3 Object Lock or signed SIEM log sink).

---

## 3. Kong Gateway Integration & Policy Enforcement

### 3.1 Bootstrap Topology (`infra/kong/bootstrap.py`)

Kong runs in DB-backed mode against logical database `kong`. `bootstrap.py` is idempotent and configures:

1. **Upstream Service** (configured via `KONG_UPSTREAM_NAME` → `KONG_UPSTREAM_URL` or via the `/services` UI).
2. **Catch-All Discovery Route** (`name: zombieapi-catchall`, `paths: ["/"]`, `strip_path: false`, `regex_priority: -100`): ensures *every* request—including undocumented shadow routes and retired v1 routes—hits Kong and emits telemetry, without overriding higher-priority enforcement routes.
3. **Global Safe-Metadata `http-log` Plugin**:
   - `http_endpoint`: `http://inspection-engine:8000/internal/v1/telemetry/kong`
   - `method`: `POST`
   - `content_type`: `application/json`
   - `queue_size`: `50`, `flush_timeout`: `2`, `timeout`: `3000`, `retry_count`: `3`
   - `headers`: `{"X-Telemetry-Token": "<TELEMETRY_INGEST_TOKEN>"}`
   - **Privacy Filter (`custom_fields_by_lua`)**: emits strictly sanitized fields; explicitly strips `request.headers.authorization`, `request.headers.cookie`, `request.querystring` values (exports only `query_param_keys` array), `request.body`, and `response.body`. Emits booleans `auth_present`, `auth_scheme` (`bearer|basic|apikey|other`), `is_tls`, `status_code`, `latency_ms`, `raw_path`, `method`, `client_ip` (hashed immediately on ingestion inside FastAPI before DB write), `user_agent` (truncated), `response_bytes`, `matched_route`, `service_name`, `request_id`.
   - **Security note on Kong `http-log`:** Kong's default `http-log` serializer includes request headers and query strings unless restricted! In `bootstrap.py`, we either configure `http-log` **without** raw headers using `custom_fields_by_lua` to null out `request` and `response` sub-objects and emit only `zombieapi_meta`, **and** FastAPI's Pydantic receiver (`extra="ignore"` or strict extraction) **never** persists raw headers, cookies, or query values even if Kong config drifts. Defense in depth!

> [!WARNING]
> **Kong OSS Admin API Authentication:** Kong OSS does not include built-in Admin API RBAC or bearer tokens.
> - **Local Dev / Base Compose:** Bind Admin API exclusively inside Docker internal network `kong_admin_net` (`KONG_ADMIN_LISTEN=0.0.0.0:8001` only reachable on `kong_admin_net` with zero host port mapping in `docker-compose.yml`).
> - **Production:** Place an Envoy or NGINX **mTLS reverse proxy** in front of `127.0.0.1:8001` verifying client certificates issued to `inspection-engine` and `worker` only, and restrict egress via network policies/security groups.

### 3.2 Scoped Per-Endpoint Route Creation for Enforcement

When enforcing a policy on normalized endpoint `(service, method, path_template)`:

1. Convert normalized template to an **anchored Kong regex path**:
   - Escape regex metacharacters in literal segments (`re.escape`).
   - Replace placeholders strictly with single-segment safe matchers:
     - `{id}` → `[0-9]+`
     - `{uuid}` → `[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`
     - `{object_id}` → `[0-9a-fA-F]{24}`
     - `{date}` → `[0-9]{4}-[0-9]{2}-[0-9]{2}`
     - `{token}` / `{email}` / `{*}` → `[^/]+`
   - Prefix with `~^` and suffix with `/?$` (Kong 3.x uses `~` prefix for regex routes).
   - Set `methods: [method]`, `strip_path: false`, `regex_priority: 1000` (higher than catch-all `-100`!), `tags: ["zombieapi-managed", "policy:<policy_id>", "endpoint:<endpoint_id>"]`.
2. Verify the generated regex is bounded (≤ 300 chars, no nested quantifiers like `(a+)+` — prevents ReDoS inside Kong PCRE!).
3. Attach the single official Kong plugin to that scoped route:

| Action | Kong Plugin | Exact Plugin Config |
| --- | --- | --- |
| `DEPRECATION_HEADERS` | `response-transformer` | `{"add":{"headers":["Deprecation:true","Sunset:<RFC7231>","Warning:299 - \"Deprecated API\""]}}` |
| `RATE_LIMIT` | `rate-limiting` | `{"minute":5,"policy":"local","limit_by":"ip","fault_tolerant":true}` |
| `IP_ALLOWLIST` | `ip-restriction` | `{"allow":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"]}` (validated CIDRs from analyst) |
| `QUARANTINE` | `request-termination` | `{"status_code":410,"content_type":"application/json","body":"{\"error\":\"endpoint_quarantined\",\"reference_id\":\"<policy_short_id>\"}"}` (`403` for `SHADOW`, `410` for `ZOMBIE`) |

> [!NOTE]
> Use `rate-limiting` `policy: "local"` in single-node MVP (zero Redis dependency). Document upgrading to PostgreSQL or Redis `policy` in multi-node HA deployments.

### 3.3 Snapshot, Rollback & Drift Reconciliation

- **Before applying/updating:** `kong_client.py` GETs any existing tagged route/plugin and stores exact JSON in `kong_policies.previous_snapshot`.
- **Rollback:** Deletes/restores the exact plugin and route from `previous_snapshot`, sets `kong_policies.status = 'ROLLED_BACK'`, recalculates `api_endpoints.enforcement_state`, emits SSE event, and appends to `audit_logs`.
- **Reconciliation (`reconciler.py`, runs every 60s):**
  1. Lists all `ACTIVE` rows in `kong_policies`.
  2. Queries Kong Admin API (`GET /routes?tags=zombieapi-managed` and `/plugins?tags=zombieapi-managed`).
  3. Compares plugin name, enabled flag, and `desired_config` fields.
  4. If missing or mutated outside platform: emits `KONG_POLICY_DRIFT` anomaly (`HIGH`/`CRITICAL`), sets `sync_state = 'DRIFT_DETECTED'`, and auto-repairs (re-applies desired config) when auto-heal is enabled, logging to `audit_logs`.
  5. If Kong Admin API is unreachable: sets `sync_state = 'SYNC_ERROR'`, increments failure gauge, triggers alert — **never silently fakes success**.

---

## 4. FastAPI Inspection Engine Specification

### 4.1 Path Normalizer & Anti-Poisoning Guards (`services/normalizer.py`)

Strict pipeline applied to every telemetry event before DB upsert:
1. Bound input length: reject/truncate paths > 1,024 bytes; cap normalized template at 256 chars and 16 segments.
2. Separate query string (extract **keys only**, max 32 keys, cap each key to 64 chars, discard values).
3. Detect double-encoding: if `unquote(unquote(path)) != unquote(path)` (for `%252f`, `%252e%252e`, etc.), set `double_encoded_flag = True` and raise `DOUBLE_ENCODING_ATTEMPT`.
4. Reject/normalize traversal (`..`, `.`), collapse duplicate `//`, strip trailing `/` except root `/`.
5. **Known scanner signature check:** Paths matching `/.env`, `/wp-login.php`, `/wp-admin`, `/.git`, `/phpmyadmin`, `/xmlrpc.php`, `/actuator/env` (when returning `404`/`405`) are flagged `is_probe = True` immediately and **do not** create `api_endpoints` rows (increment bounded per-service probe counter + emit batched `PROBE_STORM` anomaly).
6. **Spec-first matching:** Match against active `spec_operations` for that `(service_id, method)` (exact static → parameterized template e.g. `/api/v2/orders/{order_id}`), ensuring `/api/v2/orders/123` maps to the exact OpenAPI template.
7. **Heuristic placeholder collapse** (when unmatched in spec):
   - Keep version segments intact: `^v[0-9]+(\.[0-9]+)?$` → verbatim!
   - UUID → `{uuid}`
   - 24-hex ObjectId → `{object_id}`
   - ISO date `YYYY-MM-DD` → `{date}`
   - Contains `@` → `{email}`
   - Digits only → `{id}`
   - Opaque token (length ≥ 24, hex or mixed-case base64url) → `{token}`
8. **Cardinality Cap:** If service already has ≥ `ENDPOINT_CARDINALITY_CAP` (default `5,000`) distinct normalized endpoints, refuse to insert new `SHADOW` rows and emit a `CRITICAL` governance alert (prevents attacker-induced DB exhaustion!).

### 4.2 Anomaly Detection Rules (`services/anomaly_detector.py`)

| Anomaly Type | Trigger Condition | Default Severity | Dedup Window |
| --- | --- | --- | --- |
| `SHADOW_DISCOVERED` | New `SHADOW` endpoint receives ≥ 3 non-404 requests (or 1 hit matching sensitive heuristic like `debug`/`admin`/`export`). | `HIGH` (or `CRITICAL` if sensitive/unauth `2xx`) | Per endpoint while open |
| `ZOMBIE_REACTIVATION` | Any non-blocked hit on `ZOMBIE` endpoint, or ≥ 1 hit after ≥ 7 days dormancy (`last_active_before_dormancy_at`). | `CRITICAL` (`ZOMBIE`) / `HIGH` (dormant) | 6 hours per endpoint |
| `UNAUTH_2XX_ACCESS` | `auth_present = false` AND `200 <= status_code < 300` on endpoint where spec requires auth OR endpoint is `SHADOW`/`ZOMBIE` and not allowlisted public. | `CRITICAL` | Per endpoint while open |
| `SPEC_METHOD_DRIFT` | Documented path template accessed with HTTP method not in `spec_operations` returning non-`404`/`405`. | `HIGH` | Per `(endpoint, method)` |
| `SPEC_PARAM_DRIFT` | ≥ 3 occurrences of query parameter key absent from `allowed_query_params`. | `MEDIUM` | Per `(endpoint, sorted_new_keys)` |
| `TRAFFIC_SPIKE` | Current 5-min request count > `max(30, mean_hourly/12 + 3 * std)` from rolling 7-day `endpoint_metrics_hourly`. | `MEDIUM` / `HIGH` | 1 hour per endpoint |
| `AUTH_FAILURE_BURST` | ≥ 20 `401`/`403` hits in 5 minutes with failure ratio > 60%. | `HIGH` | 30 min per endpoint |
| `DOUBLE_ENCODING_ATTEMPT` | `double_encoded_flag = True`. | `HIGH` | 1 hour per service+path |
| `KONG_POLICY_DRIFT` | Reconciler detects missing/modified platform-tagged Kong route or plugin. | `CRITICAL` | Per policy while drifted |
| `PROBE_STORM` | ≥ 50 `is_probe = True` events in 5 minutes per service. | `LOW` / `MEDIUM` | 15 min per service |

### 4.3 Canonical REST API Endpoints

All `/api/v1/*` routes enforce `ConfigDict(extra="forbid")` on mutating bodies, server-side pagination (`page` ≥ 1, `page_size` ≤ 100), and explicit `Depends(require_roles(...))`.

| Method & Path | Min Role | Purpose |
| --- | --- | --- |
| `GET /healthz` | Public | Minimal liveness probe (`{"status":"ok"}`) |
| `GET /readyz` | Public | DB readiness probe (no internal details/versions) |
| `POST /internal/v1/telemetry/kong` | `X-Telemetry-Token` (internal net) | Ingest batched metadata-only Kong `http-log` events |
| `POST /api/v1/auth/login` | Public (rate-limited + lockout) | Verify Argon2id password, issue access + rotating refresh tokens |
| `POST /api/v1/auth/refresh` | Refresh token | Rotate refresh token; revoke entire family on reuse |
| `POST /api/v1/auth/logout` | Authenticated | Revoke current refresh token family |
| `GET /api/v1/auth/me` | `VIEWER` | Current user profile & role |
| `GET /api/v1/dashboard/overview` | `VIEWER` | KPI counts, classification split, 24h timeline, mode, sync health |
| `GET /api/v1/endpoints` | `VIEWER` | Paginated, filtered inventory (`service_id`, `classification`, `severity`, `enforcement_state`, `q`, `sort` allowlist) |
| `GET /api/v1/endpoints/{id}` | `VIEWER` | Endpoint detail, risk breakdown, matched spec drift, hourly metrics, policy history |
| `PATCH /api/v1/endpoints/{id}` | `DEVELOPER` (notes/team) / `SECURITY_ANALYST` (classification override, sunset) | Optimistic-locked update (`version` required) |
| `POST /api/v1/endpoints/{id}/allowlist` | `SECURITY_ANALYST` | Mark endpoint allowlisted (requires reason; audited) |
| `GET /api/v1/anomalies` | `VIEWER` | Paginated anomaly triage queue |
| `PATCH /api/v1/anomalies/{id}` | `SECURITY_ANALYST` | Update status (`INVESTIGATING`/`RESOLVED`/`FALSE_POSITIVE`), assignee, notes |
| `POST /api/v1/anomalies/{id}/escalate` | `SECURITY_ANALYST` | Create/apply Kong policy directly from anomaly evidence |
| `GET /api/v1/policies` | `VIEWER` | List active, pending approval, dry-run, expired, rolled-back policies |
| `POST /api/v1/policies` | `SECURITY_ANALYST` | Request/create policy (respects global mode & allowlist; `QUARANTINE` requires approval or explicit analyst confirmation) |
| `POST /api/v1/policies/{id}/approve` | `SECURITY_ANALYST` | Approve `PENDING_APPROVAL` policy and enforce via Kong |
| `POST /api/v1/policies/{id}/rollback` | `SECURITY_ANALYST` | Restore `previous_snapshot` in Kong and mark `ROLLED_BACK` |
| `POST /api/v1/policies/reconcile` | `ADMIN` | Trigger immediate Kong desired-vs-actual drift check |
| `GET /api/v1/allowlist` | `VIEWER` | List `protected_allowlist` patterns |
| `POST /api/v1/allowlist` / `DELETE /api/v1/allowlist/{id}` | `SECURITY_ANALYST` | Manage protected path patterns (ReDoS-validated) |
| `GET /api/v1/specs` / `GET /api/v1/specs/{id}` | `VIEWER` | List specs, versions, parsed operations |
| `POST /api/v1/specs/upload` | `DEVELOPER` | Multipart OpenAPI YAML/JSON upload (max 5 MB, `yaml.safe_load`) |
| `POST /api/v1/specs/import-url` | `SECURITY_ANALYST` | Fetch OpenAPI spec via `core/ssrf.py` |
| `POST /api/v1/webhooks/specs/{client_id}` | HMAC-SHA256 (`X-Signature-256` + `X-Timestamp` ±5 min) | CI/CD automated spec registration with replay protection |
| `GET /api/v1/audit` | `ADMIN` | Filtered, paginated immutable audit logs |
| `GET /api/v1/audit/verify` | `ADMIN` | Full hash-chain integrity check |
| `GET /api/v1/settings` / `PATCH /api/v1/settings` | `VIEWER` (read) / `ADMIN` (write) | Global `enforcement_mode`, risk thresholds, circuit breakers, retention |
| `GET /api/v1/users` / `POST /api/v1/users` / `PATCH /api/v1/users/{id}` | `ADMIN` | User provisioning, role assignment, active toggle |
| `GET /api/v1/system/health` | `ADMIN` | Detailed Kong Admin reachability, worker heartbeat, queue depth |
| `GET /api/v1/events/stream` | `VIEWER` | Authenticated SSE stream backed by PostgreSQL `LISTEN/NOTIFY` |

---

## 5. Next.js 15 Dashboard & BFF Security Design

### 5.1 Backend-for-Frontend (BFF) Proxy Pattern
Browser never talks directly to FastAPI or holds JWTs in JavaScript memory/storage:
- `/api/auth/login` → forwards credentials to `BACKEND_INTERNAL_URL/api/v1/auth/login`, sets `zombieapi_access` (`HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=900`) and `zombieapi_refresh` (`HttpOnly; SameSite=Strict; Secure; Path=/api/auth; Max-Age=604800`). Returns user profile JSON only (no tokens!).
- `/api/auth/refresh` → reads `zombieapi_refresh` cookie, calls backend refresh, rotates both cookies.
- `/api/auth/logout` → revokes refresh token server-side and clears both cookies.
- `/api/proxy/[...path]` →
  1. Verifies `Origin` (or `Referer`) matches `PUBLIC_DASHBOARD_ORIGIN` on all `POST`/`PUT`/`PATCH`/`DELETE` requests (CSRF defense).
  2. Allowlists path prefix strictly (must match safe `[a-zA-Z0-9/_-]+`, **rejects** `..`, `%2e`, `%2f`, `internal/`, query host overrides — zero SSRF!).
  3. Attaches `Authorization: Bearer <cookie>` header server-side to `BACKEND_INTERNAL_URL/api/v1/{path}`.
  4. On `401`, transparently attempts one server-side cookie refresh before returning `401` to redirect to `/login`.
- `/api/events/stream` → authenticates from cookie, pipes FastAPI SSE (`text/event-stream`) with `X-Accel-Buffering: no`, `Cache-Control: no-cache`, and abort signal cleanup on client disconnect.

### 5.2 HTTP Security Headers (`frontend/next.config.ts` & `middleware.ts`)
- `Content-Security-Policy`: `default-src 'self'; script-src 'self' 'nonce-<random>' 'strict-dynamic'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'`
- `Strict-Transport-Security`: `max-age=63072000; includeSubDomains; preload` (in staging/prod)
- `X-Frame-Options`: `DENY`
- `X-Content-Type-Options`: `nosniff`
- `Referrer-Policy`: `strict-origin-when-cross-origin`
- `Permissions-Policy`: `camera=(), microphone=(), geolocation=(), payment=()`

---

## 6. Background Worker & Periodic Jobs (`backend/app/worker.py`)

Uses PostgreSQL `job_queue` with `SELECT ... FROM job_queue WHERE status='PENDING' AND run_after <= now() ORDER BY run_after LIMIT 10 FOR UPDATE SKIP LOCKED` for horizontal safety (multiple workers never double-execute a job).

| Job / Loop | Cadence | Action |
| --- | --- | --- |
| `telemetry_classify_sweep` | Every 15 s (or immediate on new endpoint) | Match specs, update `classification`, recompute `risk_score`, run `anomaly_detector`, emit `NOTIFY` |
| `hourly_rollup` | Every 5 min | Upsert `endpoint_metrics_hourly` buckets for baseline & charts |
| `orphan_check` | Every 1 hour | Mark `DOCUMENTED` ops with no traffic > `ORPHAN_STALE_DAYS` as `ORPHAN` |
| `policy_ttl_expiry` | Every 60 s | Expire `ACTIVE` policies past `expires_at`, roll back cleanly in Kong, audit |
| `kong_reconcile` | Every 60 s | Compare desired `kong_policies` vs live Kong Admin API, flag/heal drift |
| `auto_enforce_eval` | Every 30 s | If mode ∈ `{SEMI_AUTO, AUTO_ENFORCE}`, evaluate eligible endpoints against guardrails & circuit breakers |
| `telemetry_retention_purge` | Daily | Batch-delete `telemetry_events` older than `TELEMETRY_RETENTION_DAYS` (`LIMIT 10000` batches to avoid long locks) |
| `expired_token_cleanup` | Daily | Purge expired/revoked `refresh_tokens` older than 7 days past expiry |

---

## 7. Security Threat Model (STRIDE) & OWASP API Top 10 (2023)

### 7.1 STRIDE Threat Matrix

| Threat | Component | Attack Scenario | Mitigation |
| --- | --- | --- | --- |
| **Spoofing** | Telemetry ingest | Attacker spoofs fake Kong telemetry to frame a healthy API or poison inventory | `kong_telemetry_net` isolation + `X-Telemetry-Token` (≥256-bit, `compare_digest`) + cardinality cap |
| **Spoofing** | CI/CD Webhook | Forged OpenAPI upload hides a shadow endpoint | HMAC-SHA256 signature verification (`X-Signature-256`) + `X-Timestamp` ±5 min replay window + per-service client scoping |
| **Tampering** | Kong Admin API | Compromised container disables `request-termination` | `kong_admin_net` isolation + mTLS in prod + 60s reconciler auto-heal & `CRITICAL` alert |
| **Tampering** | Audit Logs | Malicious insider alters quarantine record | `REVOKE UPDATE, DELETE, TRUNCATE` on `zombieapi_app` + SHA-256 hash chain + external root-digest export option |
| **Repudiation** | Analyst Actions | Analyst denies quarantining prod checkout API | Mandatory reason, actor `user_id`, IP hash, `request_id`, and `previous_snapshot` in hash-chained `audit_logs` |
| **Information Disclosure** | Telemetry / Logs | JWTs, session cookies, PII, or SSNs leak into Postgres/dashboard | Kong `custom_fields_by_lua` strips bodies/cookies/auth/query values; FastAPI re-sanitizes; HMAC-hashed IPs; `core/redaction.py` on logs |
| **Information Disclosure** | Error Responses | Stack traces/SQL leak topology | Sanitized global exception handlers + minimal Kong `request-termination` JSON |
| **Denial of Service** | Inventory / DB | Attacker hits `/api/v1/rand-1..100000` to exhaust DB & Kong | Path normalization, `is_probe` filtering, per-service `ENDPOINT_CARDINALITY_CAP`, rate limits, bounded batch queries |
| **Denial of Service** | Auto-Quarantine | False positive kills core API traffic | `DRY_RUN` default, `SEMI_AUTO` prod default, `protected_allowlist`, confidence threshold, hourly & % traffic circuit breakers, TTL + 1-click rollback |
| **Denial of Service** | OpenAPI Import | YAML billion-laughs bomb or ReDoS allowlist pattern | 5 MB cap, `yaml.safe_load`, alias/depth rejection, strict regex/glob validation with safe bounds |
| **Elevation of Privilege** | Auth / API | `VIEWER` approves quarantine or modifies own `role` | Default-deny `require_roles(...)`, Pydantic `extra="forbid"`, Argon2id, short JWT TTL + rotating refresh family reuse detection |
| **Elevation of Privilege** | SSRF | Analyst supplies `http://kong:8001/plugins` or `169.254.169.254` to OpenAPI URL import | `core/ssrf.py` blocks private/loopback/link-local/metadata/CGNAT IPs post-DNS, enforces HTTPS, re-validates redirects, caps size & timeout |

### 7.2 OWASP API Security Top 10 (2023) Coverage

| OWASP ID | Risk | How This Platform Defends Itself (AND Protects Customer APIs) |
| --- | --- | --- |
| **API1:2023** | BOLA | **Self:** RBAC + `owner_team` scoping on developer spec actions; UUID PKs. **Protected APIs:** Flags `AUTH_FAILURE_BURST` & anomalous access patterns. |
| **API2:2023** | Broken Auth | **Self:** Argon2id, lockout, pinned JWT algs, rotating refresh tokens w/ replay revocation, `HttpOnly` cookies. **Protected APIs:** Detects `UNAUTH_2XX_ACCESS` & weak auth schemes. |
| **API3:2023** | BOPLA / Mass Assignment | **Self:** Pydantic `extra="forbid"` + explicit response schemas (never dump ORM rows directly). **Protected APIs:** Flags unexpected query parameter drift. |
| **API4:2023** | Unrestricted Resource Consumption | **Self:** Login/API rate limits, pagination caps, 5 MB upload cap, cardinality cap, telemetry batch limits. **Protected APIs:** Kong `rate-limiting` enforcement action. |
| **API5:2023** | BFLA | **Self:** Explicit `require_roles(...)` on every endpoint + `test_rbac_matrix.py`. **Protected APIs:** Detects `SPEC_METHOD_DRIFT` (e.g., undocumented `DELETE`). |
| **API6:2023** | Sensitive Business Flows | **Self:** Anti-storm circuit breakers, approval workflow for `QUARANTINE`, replay-protected webhooks. **Protected APIs:** Detects traffic spikes & sensitive route exposure (`export`, `reset`, `bulk`). |
| **API7:2023** | SSRF | **Self:** `core/ssrf.py` on OpenAPI URL import + strict path allowlist on Next.js BFF proxy. |
| **API8:2023** | Security Misconfiguration | **Self:** Fail-closed config, internal network isolation, strict CSP/HSTS/CORS, non-root containers, read-only rootfs. **Protected APIs:** Flags non-TLS calls and missing headers. |
| **API9:2023** | Improper Inventory Management | **Core Mission:** Continuous Kong discovery + OpenAPI drift + Shadow/Deprecated/Zombie/Orphan lifecycle + gateway quarantine! |
| **API10:2023** | Unsafe Consumption of APIs | **Self:** Strict Pydantic parsing of Kong `http-log` & OpenAPI specs, bounded timeouts, schema checks on Kong Admin API responses. |

---

## 8. Container & Deployment Hardening

Applied in base `docker-compose.yml` (relaxed only in `docker-compose.dev.yml` where hot-reload requires writes):

- **Non-root users** in `backend/Dockerfile` (`uid 10001`), `frontend/Dockerfile` (`uid 10001`), `demo/upstream/Dockerfile`.
- **Multi-stage builds** (no compilers, `pip` cache, or `node_modules` dev deps in runtime images).
- **`security_opt: ["no-new-privileges:true"]`**, **`cap_drop: ["ALL"]`** on `inspection-engine`, `worker`, `dashboard`.
- **`read_only: true`** root filesystem with explicit `tmpfs: ["/tmp"]` where compatible.
- **CPU / memory limits** (`deploy.resources.limits`) to protect host from telemetry spikes.
- **No host ports** for `postgres` (`5432`) or `kong` Admin (`8001`) in `docker-compose.yml`. Only Kong Proxy (`8000`/`8443`) and Dashboard ingress (`3000` behind TLS reverse proxy in prod) bind externally.
- **Health checks** with `depends_on: condition: service_healthy` so migrations complete before `inspection-engine` and `worker` start.
- **Secret injection:** Production uses Docker secrets / Kubernetes Secrets / Vault / AWS Secrets Manager — never plain `.env` committed to git.
- **TLS Termination:** In staging/prod, terminate TLS 1.2/1.3 at edge load balancer or Kong (`:8443`) + enable `COOKIE_SECURE=true` + mTLS between `inspection-engine`/`worker` and Kong Admin proxy.

---

## 9. Testing, Quality Gates & Observability

### 9.1 Testing Pyramid

1. **Unit Tests (`backend/tests/unit/`, no DB/network):**
   - Path normalizer (IDs, UUIDs, ObjectIds, dates, emails, tokens, version preservation, double-encoding, caps).
   - Classifier (all 7 `ApiClassification` states, override precedence, sunset boundary).
   - Risk scorer (exact additive bounds 0–100, severity bands).
   - Policy guardrails (mode gating, allowlist matching, circuit breaker math).
   - SSRF validator (all blocked private/metadata/IPv6 ranges).
   - Audit hash-chain computation & tamper detection.
2. **Integration Tests (`backend/tests/integration/`, real Postgres + Kong containers):**
   - Alembic migrate up → downgrade → up cleanly.
   - `zombieapi_app` role cannot `UPDATE`/`DELETE` `audit_logs`.
   - Kong `http-log` end-to-end delivery → `api_endpoints` discovery → `anomaly` row → `NOTIFY` SSE emission.
   - `policy_engine` applies `DEPRECATION_HEADERS`, `RATE_LIMIT`, `QUARANTINE` against real Kong; live client receives `410 Gone`; rollback restores `200 OK`; manual Kong mutation triggers `KONG_POLICY_DRIFT` and auto-heals.
   - Worker `SKIP LOCKED` concurrency (2 workers claim disjoint jobs).
3. **Security Tests (`backend/tests/security/` + `frontend/tests/`):**
   - Full RBAC matrix, mass assignment (`422`), invalid/expired/alg-none JWT, refresh replay revocation, login lockout, missing/bad `X-Telemetry-Token`, HMAC webhook replay/tamper, body/token stripping assertion against DB rows, BFF CSRF Origin check, BFF path traversal, CSP header verification.
4. **CI Pipeline (`.github/workflows/ci.yml`):**
   - Backend: `ruff check`, `ruff format --check`, `mypy --strict`, `bandit -r app -ll`, `pip-audit`, `pytest` (unit + integration).
   - Frontend: `npm ci`, `npm run lint`, `npm run typecheck`, `npm audit --audit-level=high`, `npm run build`.
   - Containers: Trivy image scan (`HIGH`/`CRITICAL` fail gate), `hadolint` on Dockerfiles, `gitleaks` secret scan.

### 9.2 Observability & Operational Metrics

Structured JSON logs (`structlog`) with correlation `request_id` (redacted via `core/redaction.py`) plus internal metrics endpoint or structured heartbeat stats:
- `telemetry_events_ingested_total`, `telemetry_events_dropped_total` (auth fail / malformed / cap hit)
- `endpoints_discovered_total{classification=...}`
- `anomalies_open{severity=...}`
- `policies_applied_total{action=..., triggered_by=...}`, `policies_rollback_total`
- `circuit_breaker_tripped_total`
- `kong_reconcile_drift_total`, `kong_reconcile_errors_total`
- `job_queue_pending_depth`, `worker_last_heartbeat_timestamp`
- **Target SLOs (MVP):** Telemetry ingestion p95 < 100 ms; discovery-to-dashboard SSE latency < 20 s; quarantine enforcement propagation to Kong < 3 s after approval; zero unauthorized admin/policy mutations.
