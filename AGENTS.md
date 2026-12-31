# AGENTS.md — Coding Agent Instructions & Guardrails

> **Audience:** AI coding agents and human contributors working inside `c:\zombieapi`.
> Read [CONTEXT.md](./CONTEXT.md) and [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md) before making architectural changes. Follow every invariant below strictly.

---

## 1. Non-Negotiable Security Invariants

Never weaken or violate any of these rules to "make tests pass" or "speed up a demo":

1. **No Raw Secrets or Bodies in Telemetry:**
   - Kong `http-log` config and `telemetry_ingest.py` must **never** capture, persist, or log request/response bodies, `Cookie` values, `Authorization` token values, API key values, or query parameter **values**. Only record header presence/scheme flags and query parameter **keys**.
   - Client IPs stored in `telemetry_events` and `audit_logs` must be HMAC-SHA256 hashed via `TELEMETRY_HMAC_SALT_SECRET`.
2. **Kong Admin API Isolation:**
   - Kong Admin (`:8001`) must **never** be exposed in `docker-compose.yml` host `ports:`, never attached to `edge_net` or `ui_backend_net`, and never called directly from Next.js or client browsers.
   - Only `backend/app/services/kong_client.py` (used by `inspection-engine` and `worker`) may call Kong Admin API.
3. **Fail-Closed Startup & No Hardcoded Secrets:**
   - `config.py` must refuse to start if required secrets (`JWT_SIGNING_SECRET`, `TELEMETRY_INGEST_TOKEN`, `TELEMETRY_HMAC_SALT_SECRET`, `WEBHOOK_ENCRYPTION_KEY`, DB passwords) are missing, shorter than 32 bytes (where applicable), or equal to placeholder strings when `APP_ENV != "development"`.
   - Never hardcode fallback passwords, JWT keys, admin credentials, or telemetry tokens in source code, Dockerfiles, or committed compose files.
4. **No Tokens in Browser Storage:**
   - Next.js must store JWT access tokens and refresh tokens **exclusively** in `HttpOnly; SameSite=Strict` (`Secure` whenever `COOKIE_SECURE=true`) cookies managed by Next.js BFF route handlers (`frontend/src/app/api/**`).
   - Never place tokens in `localStorage`, `sessionStorage`, URL query strings, or Redux/React state serialized to the DOM.
5. **Anti-Outage Quarantine Guardrails:**
   - Default `DEFAULT_ENFORCEMENT_MODE` must remain `DRY_RUN`.
   - Every policy application path must pass through `policy_engine.py`, which enforces:
     1. `protected_allowlist` check (hard block on auto-quarantine and un-overridden manual quarantine),
     2. minimum confidence threshold for auto-enforcement,
     3. hourly and traffic-percentage circuit breakers,
     4. `previous_snapshot` capture before mutating Kong,
     5. `audit_logs` recording in the same workflow.
6. **Tamper-Evident Audit Log:**
   - All security-critical actions (auth login/failure/logout, role change, spec upload/delete, classification override, allowlist edit, policy create/approve/apply/rollback, enforcement mode change, webhook secret rotation, reconciliation drift) must append via `core/audit.py`.
   - Never grant `UPDATE` or `DELETE` privileges on `audit_logs` to `zombieapi_app`, and never add an API endpoint that edits or deletes audit rows.
7. **Strict SQL, Parsing, and Outbound Fetch Safety:**
   - Use SQLAlchemy 2.0 parameterized queries exclusively. Never construct SQL via f-strings or string concatenation (including dynamic `ORDER BY` / filter fields—use explicit allowlists).
   - Parse OpenAPI YAML strictly with `yaml.safe_load` and enforce max file size (default 5 MB) and YAML alias/depth protection before parsing.
   - Fetch remote OpenAPI URLs **only** through `core/ssrf.py` (HTTPS-only unless dev flag, DNS resolution check blocking RFC1918/loopback/link-local/`169.254.169.254`/IPv6 ULA/CGNAT, redirect re-validation, strict timeout and byte limit, `ALLOW_PRIVATE_OPENAPI_URLS=false` by default).
   - Never evaluate user-supplied strings as regex without safe glob/RE2/bounded pattern validation (prevent ReDoS in `protected_allowlist`).
8. **Constant-Time Secret Comparisons & Strict JWT Verification:**
   - Compare `X-Telemetry-Token` and webhook HMAC-SHA256 signatures exclusively with `hmac.compare_digest`.
   - Verify JWTs with an explicitly pinned `algorithms` list (never accept `none` or infer from header), validating `iss`, `aud`, `exp`, `nbf`, `iat`, and `sub`.
9. **Sanitized Responses & Structured Logging:**
   - Public error responses (including Kong `request-termination` bodies and FastAPI exception handlers) must never return stack traces, SQL errors, internal hostnames, Kong IDs, or secret fragments—return a sanitized error code and correlation `request_id`.
   - Pass all structured log dicts through `core/redaction.py`.
10. **No Demo Artifacts in Production:**
    - Never introduce synthetic demo services, hardcoded fallback upstreams (e.g. `demo-upstream`), or fake credentials into base/production Compose files, backend defaults, or frontend bundles.

---

## 2. Repository Structure & Ownership Rules

Place code strictly according to the canonical layout in [CONTEXT.md](./CONTEXT.md#9-canonical-file--service-map):

- `backend/app/api/v1/` — Thin HTTP routers only (request validation, auth/RBAC dependency, service call, response schema). **No** raw SQL or Kong HTTP calls inside routers.
- `backend/app/api/internal/` — Internal telemetry receiver only (`/internal/v1/telemetry/kong`). Must require `X-Telemetry-Token`.
- `backend/app/services/` — Pure domain & orchestration logic (`normalizer.py`, `classifier.py`, `risk_scorer.py`, `anomaly_detector.py`, `spec_importer.py`, `policy_engine.py`, `kong_client.py`, `reconciler.py`, `event_bus.py`). Keep `normalizer.py`, `classifier.py`, and `risk_scorer.py` pure/deterministic so unit tests need zero I/O.
- `backend/app/db/models/` — SQLAlchemy 2.0 `DeclarativeBase` mapped models. Every schema change **must** have a corresponding Alembic migration in `backend/alembic/versions/` using the migrator DB role.
- `backend/app/core/` — Cross-cutting security primitives (`security.py`, `audit.py`, `redaction.py`, `rate_limit.py`, `ssrf.py`).
- `backend/app/worker.py` — Runs background tasks via PostgreSQL `FOR UPDATE SKIP LOCKED` and periodic schedules; shares `backend/app/` codebase with zero duplicated business logic.
- `frontend/src/app/api/` — Next.js BFF proxy routes. Validate `Origin`/`Host` header on every state-changing method (`POST`, `PUT`, `PATCH`, `DELETE`), enforce cookie flags, forward allowlisted headers only, and never allow SSRF path traversal (`..`, arbitrary upstream host injection) when proxying to `BACKEND_INTERNAL_URL`.
- `frontend/src/components/` — Reusable UI components. Never render untrusted strings (endpoint paths, query keys, user notes, spec titles) via `dangerouslySetInnerHTML`.
- `infra/` — PostgreSQL init/backup scripts, Kong bootstrap script, and production Nginx TLS/mTLS templates.

---

## 3. Coding Conventions

### Python (`backend/`)
- **Python 3.12+**, full type annotations on all functions and public attributes (`mypy --strict` clean).
- **Formatting & Linting:** `ruff format` and `ruff check` (enable `B`, `E`, `F`, `I`, `S`, `UP`, `ASYNC` rules; keep line length 100).
- **Async Hygiene:** Never use blocking I/O (`requests`, `time.sleep`, sync SQLAlchemy sessions) inside `async def` FastAPI routes or worker coroutines. Use `httpx.AsyncClient` with explicit connect/read timeouts and connection pooling.
- **Validation:** Use Pydantic v2 models with `model_config = ConfigDict(extra="forbid")` on mutating request schemas to prevent mass assignment (BOPLA / API3:2023).
- **Optimistic Locking:** Updates to `api_endpoints` classification/enforcement fields must check `version` to avoid lost updates between worker sweeps and analyst overrides.
- **Explicit Authorization:** Every `/api/v1/*` route (except `/api/v1/auth/login` and `/api/v1/auth/refresh`) must declare an explicit `Depends(require_roles(...))` dependency. Default-deny: no implicit authenticated route without explicit role specification.

### TypeScript / Next.js (`frontend/`)
- **TypeScript `strict: true`**; no `any`, no `@ts-ignore` without documented justification.
- **App Router conventions:** Server Components by default; mark `"use client"` only on interactive leaves.
- **State & Real-Time:** Use TanStack Query or typed fetch helpers against `/api/proxy/*`; connect SSE via `/api/events/stream` with exponential backoff and clean abort on unmount.
- **Security Headers:** Keep strict CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and `Permissions-Policy` in `frontend/next.config.ts` / middleware.
- **No Unbounded DOM Lists:** Paginate endpoints, anomalies, and audit logs server-side (default page size 25, max 100).

### SQL & Migrations (`backend/alembic/`)
- Never call `Base.metadata.create_all()` in production app startup.
- Use Alembic migrations exclusively, executed via `ZOMBIEAPI_MIGRATOR_USER` before app startup.
- Every migration must include a working `downgrade()` unless explicitly justified (e.g., destructive data backfill).
- Name constraints and indexes explicitly (`pk_`, `fk_`, `uq_`, `ix_`, `ck_`).
- Store timestamps in `TIMESTAMPTZ` (UTC).

### Kong Gateway (`infra/kong/` & `kong_client.py`)
- Tag every Kong route and plugin created by this platform with `tags: ["zombieapi-managed", "policy:<policy_uuid>"]` so reconciliation can safely distinguish platform-managed objects from pre-existing operator config.
- Every mutating call in `kong_client.py` must be **idempotent** (check existing state / handle `409 Conflict` gracefully) and enforce strict timeouts + bounded retries with exponential backoff (never infinite retry).
- Before deleting/replacing a plugin during rollback or update, snapshot the exact prior JSON representation into `kong_policies.previous_snapshot`.
- **Never** create a Kong route/plugin referencing raw unnormalized user paths containing unbounded cardinality; bind enforcement policies strictly to normalized route regexes anchored properly (`^/api/v1/orders/[^/]+$`) with explicit `methods` and exact `service` scoping!

---

## 4. Prohibited Patterns

Do **not** introduce any of the following:
- `allow_origins=["*"]` combined with `allow_credentials=True` in CORS.
- `verify=False` on TLS clients in production paths.
- `subprocess.run(..., shell=True)`, `eval()`, `exec()`, `pickle.loads()`, or `yaml.load()`.
- `localStorage.setItem("token", ...)`.
- Unbounded `SELECT *` on `telemetry_events` or `audit_logs` without `LIMIT` and time range filter.
- Exposing port `8001` (Kong Admin) or `5432` (PostgreSQL) in the base `docker-compose.yml`.
- Mutating `audit_logs` or bypassing `policy_engine.py` with direct `kong_client.py` calls from routers.
- Catching bare `except Exception: pass` (always log redacted context or re-raise).
- Putting real API keys, `.env` files, private keys, or DB dumps into git.

---

## 5. Standard Verification Workflow

Before declaring any build phase or task complete, run the relevant checks (and report exact pass/fail output—never claim checks passed without running them).

### Windows PowerShell (Local)
```powershell
# Backend lint, typecheck, security scan, tests
Set-Location c:\zombieapi\backend
ruff check app tests
ruff format --check app tests
mypy app
bandit -r app -ll
pytest -q

# Frontend typecheck, lint, build
Set-Location c:\zombieapi\frontend
npm run lint
npm run typecheck
npm run build
```

### Docker Compose Stack Verification
```powershell
Set-Location c:\zombieapi
docker compose -f docker-compose.yml -f docker-compose.dev.yml config --quiet
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
docker compose ps
# Verify Kong Admin API is NOT reachable from host in base compose:
docker compose -f docker-compose.yml config --services
# Verify audit chain integrity:
docker compose exec inspection-engine python /app/scripts/verify-audit-chain.py
```

### Mandatory Security Test Cases to Keep Green
Every PR touching the respective subsystem must keep these tests passing:
- `test_normalizer.py`: UUID/ID/token collapse, version preservation (`/v1` vs `/v2`), double-encoding detection, path-length & cardinality caps.
- `test_telemetry_auth.py`: Missing/wrong `X-Telemetry-Token` rejected (`401`/`403`); raw `Authorization`/`Cookie`/body fields stripped and never stored.
- `test_rbac_matrix.py`: Every role (`VIEWER`, `DEVELOPER`, `SECURITY_ANALYST`, `ADMIN`) denied unauthorized routes (`403`) and unauthenticated callers denied (`401`).
- `test_mass_assignment.py`: Extra fields like `role`, `is_allowlisted`, `enforcement_state` rejected (`422`) on public schemas.
- `test_ssrf_guard.py`: `http://169.254.169.254`, `http://127.0.0.1`, `http://kong:8001`, DNS rebinding / private CIDR blocked on OpenAPI URL import.
- `test_policy_guardrails.py`: `DRY_RUN` performs zero Kong writes; `protected_allowlist` blocks quarantine; circuit breaker stops quarantine storm; rollback restores exact `previous_snapshot`.
- `test_audit_chain.py`: Valid chain passes; modifying/deleting any row in `audit_logs` fails chain verification; `zombieapi_app` DB role receives permission denied on `UPDATE`/`DELETE`.
- `test_refresh_rotation.py`: Reusing a rotated refresh token revokes the entire token family.
- `test_bff_csrf.py`: Cross-origin `POST` to Next.js `/api/proxy/*` rejected (`403`); path traversal `/api/proxy/../../internal/v1/telemetry/kong` rejected (`400`/`403`).

---

## 6. Working Style for Agents

1. **Build incrementally by phase** following [STEPS.md](./STEPS.md); complete and verify each phase's exit gate before advancing.
2. **Keep changes minimal and cohesive** — do not refactor unrelated files or add unrequested infrastructure (e.g., Redis, Celery, Kafka).
3. **Update docs when contracts change** — if you change an env var, table column, API endpoint, role permission, or compose service name, update `CONTEXT.md`, `IMPLEMENTATION_PLAN.md`, and `README.md` in the same change set.
4. **Never fake enforcement or tests** — mock Kong only in unit tests; run real integration tests against a containerized Kong + PostgreSQL instance before claiming end-to-end completion.
5. **Confirm destructive changes** — ask before dropping volumes, resetting databases, switching default `enforcement_mode` away from `DRY_RUN`, or disabling security controls.
6. **Commit hygiene** — use Conventional Commits (`feat(policy): ...`, `fix(normalizer): ...`, `sec(auth): ...`, `docs: ...`). Never commit `.env` or secrets.
