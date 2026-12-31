# STEPS.md — Step-by-Step Build & Verification Guide

> **Purpose:** Actionable, ordered execution checklist taking `c:\zombieapi` from an empty folder to a verified, security-hardened **Zombie API Discovery & Defence Platform** running locally with a live demo lab.
>
> **Companion docs:** [CONTEXT.md](./CONTEXT.md) · [AGENTS.md](./AGENTS.md) · [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md) · [README.md](./README.md)

> [!NOTE]
> Local shell snippets below use **Windows PowerShell 5.1** syntax (using `;` instead of `&&`). Docker Compose commands work identically on Linux/macOS/WSL2.

---

## Phase 0 — Prerequisites & Local Secrets Setup

### Checklist
- [ ] Docker Desktop (with Docker Compose v2 and WSL2 backend on Windows) running and healthy.
- [ ] Python 3.12+ installed locally (for linting, unit tests, and generating secrets).
- [ ] Node.js 22 LTS & npm installed locally (for Next.js dev checks and builds).
- [ ] Git initialized in `c:\zombieapi` with a strict `.gitignore` blocking `.env`, `*.pem`, `*.key`, `__pycache__/`, `.venv/`, `node_modules/`, `.next/`, and DB dumps.

### Verify Prerequisites
```powershell
Set-Location c:\zombieapi
docker --version
docker compose version
python --version
node --version
npm --version
```

### Generate `.env` From `.env.example` (Never Commit `.env`!)
Create `.env.example` containing all canonical variables from [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md) / [README.md](./README.md), then generate strong CSPRNG secrets locally:

```powershell
python -c "import secrets, base64; print('JWT_SIGNING_SECRET=' + secrets.token_hex(32)); print('TELEMETRY_INGEST_TOKEN=' + secrets.token_hex(32)); print('TELEMETRY_HMAC_SALT_SECRET=' + secrets.token_hex(32)); print('WEBHOOK_ENCRYPTION_KEY=' + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
```

Copy `.env.example` to `.env`, paste the generated secrets, set distinct strong passwords for `POSTGRES_SUPERUSER_PASSWORD`, `ZOMBIEAPI_MIGRATOR_PASSWORD`, `ZOMBIEAPI_APP_PASSWORD`, `KONG_DB_PASSWORD`, and `SEED_ADMIN_PASSWORD`, and keep:
```dotenv
APP_ENV=development
COOKIE_SECURE=false
DEFAULT_ENFORCEMENT_MODE=DRY_RUN
ALLOW_PRIVATE_OPENAPI_URLS=false
```

**Exit Gate:** `docker compose version` succeeds, `.env` exists locally, and `git status` confirms `.env` is ignored.

---

## Phase 1 — Infrastructure & Network Segmentation

### Checklist
- [ ] Create `infra/postgres/init/01-init-dbs-and-roles.sh` (or templated SQL run via entrypoint) creating:
  - `kong` DB owned by `kong_user`
  - `zombieapi` DB with `zombieapi_migrator` (DDL owner) and `zombieapi_app` (DML only)
  - Zero cross-database privileges between `kong_user` and `zombieapi`.
- [ ] Create `docker-compose.yml` (base hardened stack):
  - Networks: `edge_net`, `upstream_net` (`internal: true`), `kong_telemetry_net` (`internal: true`), `kong_admin_net` (`internal: true`), `db_net` (`internal: true`), `ui_backend_net` (`internal: true`).
  - Services: `postgres` (Postgres 16), `kong-migrations`, `kong` (Kong 3.8+ DB-backed), `db-migrate` (one-shot Alembic migrator using `ZOMBIEAPI_MIGRATOR_USER`), `inspection-engine`, `worker`, `dashboard`.
  - Confirm **neither** `5432` nor `8001` appears under `ports:` in base `docker-compose.yml`.
  - Attach `security_opt: ["no-new-privileges:true"]`, `cap_drop: ["ALL"]`, `read_only: true` + `tmpfs: ["/tmp"]`, and resource limits on app services.
- [ ] Create `docker-compose.dev.yml` for local debugging overrides (bind `127.0.0.1:8080:8000` for backend Swagger dev testing if desired, hot reload mounts). Keep Kong Admin (`:8001`) unexposed unless explicitly debugging.
- [ ] Create `docker-compose.demo.yml` (`profiles: ["demo"]`) for `demo-upstream` and `traffic-simulator`.

### Verify Phase 1
```powershell
Set-Location c:\zombieapi
docker compose -f docker-compose.yml -f docker-compose.dev.yml config --quiet
docker compose -f docker-compose.yml -f docker-compose.demo.yml config --quiet
docker compose up -d postgres
docker compose ps
```

**Exit Gate:** `postgres` reports `healthy`, both `kong` and `zombieapi` databases exist, and `kong_user` cannot connect to `zombieapi`.

---

## Phase 2 — Backend Core, Schema & Migrations (`backend/`)

### Checklist
- [ ] Scaffold `backend/pyproject.toml` with FastAPI, Uvicorn, Pydantic v2, `pydantic-settings`, SQLAlchemy 2.0, `asyncpg`, Alembic, `httpx`, `structlog`, `argon2-cffi`, `PyJWT`, `PyYAML`, `cryptography`, `python-multipart`; dev deps: `pytest`, `pytest-asyncio`, `ruff`, `mypy`, `bandit`, `pip-audit`.
- [ ] Implement `backend/app/config.py` with **fail-closed validation** (reject weak/placeholder secrets, forbid `COOKIE_SECURE=false` outside `APP_ENV=development`).
- [ ] Implement `backend/app/core/`:
  - `redaction.py` (scrubs auth/cookie/password/token/secret keys from logs & audit metadata)
  - `security.py` (Argon2id hash/verify, pinned JWT sign/verify, CSPRNG refresh tokens, SHA-256 hashing, HMAC `compare_digest`, RBAC `require_roles(...)`)
  - `audit.py` (advisory-locked SHA-256 hash-chained append-only writer & chain verifier)
  - `rate_limit.py` (login & sensitive endpoint throttling)
  - `ssrf.py` (DNS-resolving private/metadata/loopback/link-local blocker + redirect checks)
- [ ] Implement SQLAlchemy 2.0 ORM models in `backend/app/db/models/` matching all 15 tables in [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md#22-core-ddl-schema-zombieapi-db--implemented-via-alembic).
- [ ] Create initial Alembic migration including:
  - All enums, tables, explicit `pk_`/`fk_`/`uq_`/`ix_`/`ck_` constraints
  - `REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM zombieapi_app;`
  - Exact grants for `zombieapi_app` on app tables & sequences
- [ ] Create `scripts/seed-demo.py` (reads `SEED_ADMIN_EMAIL` / `SEED_ADMIN_PASSWORD` from env, creates initial `ADMIN` user + default `platform_settings` with `enforcement_mode = "DRY_RUN"`).
- [ ] Create `scripts/verify-audit-chain.py`.
- [ ] Create multi-stage non-root `backend/Dockerfile` (`uid 10001`).

### Verify Phase 2
```powershell
Set-Location c:\zombieapi\backend
ruff check app tests
mypy app
bandit -r app -ll
Set-Location c:\zombieapi
docker compose up -d postgres
docker compose run --rm db-migrate alembic upgrade head
docker compose run --rm db-migrate alembic downgrade base
docker compose run --rm db-migrate alembic upgrade head
```

**Exit Gate:** Migration upgrades, downgrades, and re-upgrades cleanly; `zombieapi_app` receives `permission denied for table audit_logs` on an attempted `UPDATE` or `DELETE`.

---

## Phase 3 — Discovery Engine: Normalizer, Spec Importer & Telemetry

### Checklist
- [ ] Implement `backend/app/services/normalizer.py`:
  - Max path length/segment caps, trailing slash & `//` cleanup
  - Single-pass percent decode + double-encoding flag
  - Scanner/probe detection (`/.env`, `/wp-admin`, `/wp-login.php`, `/.git`, etc.)
  - OpenAPI template matching first, heuristic placeholders second (`{uuid}`, `{object_id}`, `{date}`, `{email}`, `{id}`, `{token}`) while preserving `v0`/`v1`/`v2`
  - Query param **key-only** extraction (discard all values)
- [ ] Implement `backend/app/services/spec_importer.py`:
  - Strict 5 MB upload cap, `yaml.safe_load`, alias/depth rejection
  - Flattens OpenAPI 3.0/3.1 operations, `deprecated`, `x-sunset` / `sunset_at`, `security` (`requires_auth` / `is_public`), `parameters` (`in: query`), response status codes
  - Supports multipart upload, SSRF-guarded URL import, and HMAC-SHA256 webhook upload
- [ ] Implement `backend/app/services/telemetry_ingest.py` and `backend/app/api/internal/telemetry.py`:
  - Verify `X-Telemetry-Token` via `hmac.compare_digest`
  - Pydantic schema drops/ignores bodies, cookies, auth values, query values
  - HMAC-SHA256 hash client IP immediately before insert
  - Enforce `ENDPOINT_CARDINALITY_CAP` per service
  - Write `telemetry_events` and update/enqueue classification sweep
- [ ] Write & run unit + security tests: `test_normalizer.py`, `test_telemetry_auth.py`, `test_ssrf_guard.py`, `test_spec_importer.py`.

### Verify Phase 3
```powershell
Set-Location c:\zombieapi\backend
pytest tests/unit/test_normalizer.py tests/security/test_telemetry_auth.py tests/security/test_ssrf_guard.py -q
```

**Exit Gate:** All normalizer edge cases pass; missing/wrong `X-Telemetry-Token` returns `401`/`403`; injected `authorization`/`cookie`/`body` fields never appear in Postgres; SSRF test URLs are blocked.

---

## Phase 4 — Classifier, Risk Scorer, Anomaly Detector & Worker

### Checklist
- [ ] Implement `backend/app/services/classifier.py` (all 7 `ApiClassification` states, override precedence, sunset boundary checks, `ORPHAN` staleness logic).
- [ ] Implement `backend/app/services/risk_scorer.py` (exact 0–100 additive model + explainable JSON `risk_breakdown` + `LOW/MEDIUM/HIGH/CRITICAL` bands).
- [ ] Implement `backend/app/services/anomaly_detector.py` (all 10 anomaly types with dedup keys & severity rules).
- [ ] Implement `backend/app/services/event_bus.py` (`asyncpg` `LISTEN dashboard_events` fan-out to SSE subscribers with clean reconnect & bounded per-client queues).
- [ ] Implement `backend/app/worker.py`:
  - `FOR UPDATE SKIP LOCKED` job consumer
  - Loops: `telemetry_classify_sweep` (15 s), `hourly_rollup` (5 min), `orphan_check` (1 h), `policy_ttl_expiry` (60 s), `kong_reconcile` (60 s), `auto_enforce_eval` (30 s), `telemetry_retention_purge` (daily), `expired_token_cleanup` (daily)
  - Graceful `SIGTERM` shutdown releasing locked jobs cleanly.
- [ ] Write unit & concurrency tests: `test_classifier.py`, `test_risk_scorer.py`, `test_anomaly_detector.py`, `test_worker_skip_locked.py`.

**Exit Gate:** Unit tests pass; two concurrent worker processes never double-claim the same `job_queue` row; `NOTIFY` delivers JSON event payloads within 1 second.

---

## Phase 5 — Kong Gateway Integration, Policy Engine & Reconciliation

### Checklist
- [ ] Implement `infra/kong/bootstrap.py` (idempotently creates upstream service, `zombieapi-catchall` route at `regex_priority: -100`, and metadata-only `http-log` plugin with `X-Telemetry-Token` header and `custom_fields_by_lua` stripping bodies/headers/query values).
- [ ] Implement `backend/app/services/kong_client.py`:
  - Strict anchored regex builder (`~^.../?$`, `re.escape` literals, bounded length, ReDoS check)
  - Official plugins only: `response-transformer`, `rate-limiting`, `ip-restriction`, `request-termination`
  - Tags every managed object with `["zombieapi-managed", "policy:<id>", "endpoint:<id>"]`
  - Snapshots previous state before mutation; idempotent upsert/rollback; bounded timeouts & retries
- [ ] Implement `backend/app/services/policy_engine.py`:
  - Checks `enforcement_mode` (`DRY_RUN`, `SEMI_AUTO`, `AUTO_ENFORCE`)
  - Enforces `protected_allowlist` (ReDoS-safe pattern check)
  - Enforces minimum sample confidence and circuit breakers (`AUTO_QUARANTINE_MAX_PER_HOUR`, `AUTO_QUARANTINE_MAX_TRAFFIC_PCT`)
  - Writes `kong_policies` + hash-chained `audit_logs` + SSE notification
- [ ] Implement `backend/app/services/reconciler.py`:
  - Compares DB `ACTIVE` policies vs live Kong routes/plugins
  - Raises `KONG_POLICY_DRIFT` (`CRITICAL`) and optionally auto-heals
- [ ] Write unit & real-Kong integration tests: `test_policy_guardrails.py`, `test_kong_enforcement_integration.py`.

### Verify Phase 5
```powershell
Set-Location c:\zombieapi
docker compose up -d kong-migrations
docker compose up -d kong inspection-engine worker
docker compose run --rm inspection-engine python /app/infra/kong/bootstrap.py
pytest backend/tests/integration/test_kong_enforcement_integration.py -q
```

**Exit Gate:** Real Kong accepts a synthetic test request, delivers metadata-only telemetry to FastAPI, applies `request-termination` (`410 Gone`), blocks live requests, and restores `200 OK` on rollback.

---

## Phase 6 — Complete FastAPI REST API & Auth Hardening

### Checklist
- [ ] Wire routers in `backend/app/api/v1/`: `auth.py`, `dashboard.py`, `endpoints.py`, `anomalies.py`, `policies.py`, `specs.py`, `audit.py`, `settings.py`, `users.py`, `system.py`, `events.py`.
- [ ] Enforce global security middleware:
  - Correlation `X-Request-ID`
  - Strict CORS (`CORS_ALLOWED_ORIGINS` exact match, never `*` with credentials)
  - Sanitized global exception handlers (no tracebacks/SQL errors returned)
  - `extra="forbid"` on all mutating Pydantic schemas
  - Explicit `Depends(require_roles(...))` on every protected route
- [ ] Implement login lockout (5 failures / 15 min) + refresh token rotation + family reuse revocation.
- [ ] Implement `/healthz` and `/readyz` minimal probes.
- [ ] Write & run full security test suite: `test_rbac_matrix.py`, `test_mass_assignment.py`, `test_refresh_rotation.py`, `test_audit_chain.py`, `test_webhook_hmac.py`.

### Verify Phase 6
```powershell
Set-Location c:\zombieapi\backend
pytest tests/security/ -q
```

**Exit Gate:** 100% pass across RBAC matrix, mass-assignment, refresh-reuse, webhook replay, and audit-tamper tests.

---

## Phase 7 — Next.js 15 Dashboard & Secure BFF (`frontend/`)

### Checklist
- [ ] Scaffold Next.js 15 (App Router, TypeScript `strict: true`, Tailwind CSS v4, Recharts, TanStack Query, Lucide icons).
- [ ] Implement `frontend/next.config.ts` (`output: "standalone"`) and `frontend/src/middleware.ts` (strict nonce-based CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, auth gate redirecting unauthenticated users to `/login`).
- [ ] Implement BFF route handlers in `frontend/src/app/api/`:
  - `auth/login`, `auth/refresh`, `auth/logout` (`HttpOnly; SameSite=Strict` cookies; `Secure` when `COOKIE_SECURE=true`)
  - `proxy/[...path]` (CSRF `Origin` check on mutations, strict path allowlist blocking `..` / `%2e` / `internal/`, single transparent refresh on `401`)
  - `events/stream` (authenticated SSE pipe with abort cleanup)
- [ ] Build all 8 views:
  1. `/login` (clean login with error/lockout messaging)
  2. `/` (Overview Command Center: KPI cards, classification donut, 24h discovery/quarantine chart, mode badge, live SSE alert ticker)
  3. `/endpoints` (Filterable, paginated inventory with classification/severity/enforcement badges)
  4. `/endpoints/[id]` (Detail & Drift Inspector: risk breakdown bar, spec vs live diff, metrics chart, safe actions with reason & TTL modal)
  5. `/anomalies` (Triage Queue: filter by status/severity, assign, resolve/false-positive, escalate to quarantine)
  6. `/policies` (Quarantine Console: enforcement mode banner, active/pending/dry-run tabs, approve, rollback, protected allowlist, drift sync status)
  7. `/specs` (OpenAPI Registry: upload YAML/JSON, import URL, sunset dates, webhook clients)
  8. `/audit` & `/settings` (Tamper-evident audit viewer + "Verify Chain Integrity" button, global mode/threshold/circuit-breaker settings, user/RBAC management)
- [ ] Create multi-stage non-root `frontend/Dockerfile` (`uid 10001`).

### Verify Phase 7
```powershell
Set-Location c:\zombieapi\frontend
npm run lint
npm run typecheck
npm run build
npm audit --audit-level=high
```

**Exit Gate:** Zero TS errors, zero ESLint errors, clean production standalone build, CSRF & path-traversal tests passing, and browser DevTools confirms **no JWT in `localStorage`/`sessionStorage`**.

---

## Phase 8 — Demo Upstream, Live Traffic Simulation & End-to-End Walkthrough

### Checklist
- [ ] Build `infra/demo/openapi-v1.yaml` (deprecated endpoints with past `x-sunset` date) and `infra/demo/openapi-v2.yaml` (active endpoints).
- [ ] Build `demo/upstream/main.py` with **strictly fake synthetic data**:
  - Documented v2: `GET /api/v2/health`, `GET /api/v2/orders`, `GET /api/v2/orders/{order_id}`
  - Deprecated/Zombie v1: `GET /api/v1/orders/{order_id}`, `POST /api/v1/legacy-auth`
  - Shadow (undocumented!): `GET /api/v1/debug/env-summary`, `GET /api/internal/export-users`, `POST /api/v2/admin/bulk-reset`
- [ ] Build `demo/simulator/simulate.py` generating baseline v2 traffic, zombie reactivation, shadow unauth `2xx` hits, undocumented query param drift, and `404` scanner probes (`/.env`, `/wp-login.php`).
- [ ] Run the full stack with the demo profile and execute the end-to-end verification scenario:

```powershell
Set-Location c:\zombieapi
docker compose -f docker-compose.yml -f docker-compose.dev.yml -f docker-compose.demo.yml --profile demo up -d --build
docker compose exec inspection-engine python /app/scripts/seed-demo.py
docker compose exec inspection-engine python /app/infra/kong/bootstrap.py
```

### Live End-to-End Acceptance Checklist
- [ ] Open `http://localhost:3000`, sign in with `SEED_ADMIN_EMAIL` / `SEED_ADMIN_PASSWORD`.
- [ ] Upload `infra/demo/openapi-v1.yaml` and `infra/demo/openapi-v2.yaml` under **Specs** (and add `GET /api/v2/health` to **Protected Allowlist**).
- [ ] Within 30–60 seconds of `traffic-simulator` running, confirm dashboard live SSE updates show:
  - `/api/v2/orders/{order_id}` classified `DOCUMENTED` (`LOW`)
  - `/api/v1/orders/{order_id}` classified `ZOMBIE` (`CRITICAL` when hit unauth)
  - `/api/internal/export-users` and `/api/v1/debug/env-summary` classified `SHADOW` (`HIGH`/`CRITICAL`)
  - `/.env` and `/wp-login.php` **excluded** from inventory (`PROBE_NOISE`)
- [ ] Confirm in `DRY_RUN` mode: policy rule records `DRY_RUN` and `curl.exe -i http://localhost:8000/api/v1/orders/42` still returns `200 OK`.
- [ ] Switch to `SEMI_AUTO` (or click **Quarantine** on `/api/v1/orders/{id}`), approve the policy, and verify:
  - `http://localhost:8000/api/v1/orders/42` returns **`410 Gone`** with sanitized JSON (`error`, `reference_id`).
  - `http://localhost:8000/api/v2/orders/42` still returns **`200 OK`**.
  - Attempt to quarantine allowlisted `/api/v2/health` is **blocked**.
- [ ] Click **Rollback** on the quarantine policy and verify `http://localhost:8000/api/v1/orders/42` returns **`200 OK`** again.
- [ ] Open **Audit Log** and click **Verify Chain Integrity** → reports **VALID**.
- [ ] Inspect `telemetry_events` in Postgres to confirm **zero** raw `Authorization` headers, cookies, bodies, or plaintext IPs exist.

---

## Phase 9 — CI/CD, Hardening & Release Readiness

### Checklist
- [ ] Add `.github/workflows/ci.yml`: `ruff`, `mypy --strict`, `bandit`, `pip-audit`, `pytest`, `npm run lint/typecheck/build`, `npm audit`, `hadolint`, `gitleaks`, Trivy image scans.
- [ ] Verify base compose has zero exposed DB/Admin ports:
  ```powershell
  docker compose -f docker-compose.yml config
  ```
- [ ] Run audit verification script:
  ```powershell
  docker compose exec inspection-engine python /app/scripts/verify-audit-chain.py
  ```
- [ ] Document any production-only steps completed (TLS certs, mTLS proxy before Kong Admin `:8001`, external secrets manager, WORM audit root-digest export).

---

## Troubleshooting Quick Reference

| Symptom | Likely Cause | Fix |
| --- | --- | --- |
| `inspection-engine` exits immediately on boot | Missing/short secret in `.env` (fail-closed validation) | Regenerate secrets with ≥ 32 bytes in `.env` |
| No endpoints appear in Dashboard | `bootstrap.py` not run, wrong `X-Telemetry-Token`, or Kong can't reach `kong_telemetry_net` | Check `docker compose logs kong inspection-engine`, re-run `bootstrap.py`, verify token matches |
| Quarantine shows `SYNC_ERROR` | Kong Admin API unreachable on `kong_admin_net` | Verify `worker`/`inspection-engine` share `kong_admin_net` with `kong` and `KONG_ADMIN_URL=http://kong:8001` |
| Cookie login redirects back to `/login` on HTTP localhost | `COOKIE_SECURE=true` in local dev over HTTP | Set `APP_ENV=development` and `COOKIE_SECURE=false` in local `.env` only |
| `db-migrate` fails with permission denied | Using `ZOMBIEAPI_APP_USER` instead of `ZOMBIEAPI_MIGRATOR_USER` | Ensure `db-migrate` container uses migrator credentials |
| `audit/verify` reports broken hash | Manual SQL edit/delete on `audit_logs` | Investigate immediately as a tampering incident; compare against external root-digest snapshot |
