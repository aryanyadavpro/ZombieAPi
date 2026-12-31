# CONTEXT.md — Zombie API Discovery & Defence Platform

> **Purpose of this file:** Single source of truth for domain context, problem framing, architecture concepts, taxonomy, terminology, security posture, and canonical technical decisions. Read this before writing or modifying code in this repository.
>
> **Companion docs:** [AGENTS.md](./AGENTS.md) · [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md) · [STEPS.md](./STEPS.md) · [README.md](./README.md)

---

## 1. Project Identity & Mission

- **Name:** Zombie API Discovery & Defence Platform
- **Repository / Package Name:** `zombieapi`
- **Category:** API Security & Governance
- **Core Stack:** Python 3.12, FastAPI, Kong Gateway (3.x OSS), Next.js 15 (App Router, TypeScript), PostgreSQL 16
- **Mission:** Continuously discover, classify, risk-score, monitor, and safely quarantine **shadow**, **deprecated/zombie**, and **drifted** APIs at the API gateway before they can be exploited—with real-time anomaly triage and tamper-evident governance.

### Problem Statement

Modern engineering teams ship API versions rapidly, spin up temporary debug/export routes, and retire frontend clients without fully decommissioning backend routes. Over time, API gateways and backend services accumulate **improper inventory** (OWASP API9:2023):

1. **Shadow APIs** — Live endpoints deployed to production without being documented in OpenAPI specs or reviewed by security (e.g., `/api/internal/export-users`, `/api/v1/debug/env-summary`).
2. **Zombie APIs** — Deprecated or retired endpoints (e.g., `/api/v1/orders/{id}`, `/api/v1/legacy-auth`) left active past their sunset date, often missing newer auth checks, rate limits, schema validation, or patches—yet still receiving live traffic.
3. **Orphan / Stale APIs** — Documented routes that receive no legitimate traffic beyond a staleness window, waiting to become unmaintained zombies.
4. **Contract & Auth Drift** — Documented routes accessed with undocumented HTTP methods, unexpected query parameters, or returning `2xx` responses **without authentication**.

Manual spreadsheets and quarterly audits fail because API inventory drifts on every deployment. This platform closes the loop automatically between **gateway telemetry → inspection & classification → anomaly triage → policy enforcement (Kong) → audit & rollback**.

---

## 2. Core Design Principles

1. **Fail-Safe Enforcement (Zero Accidental Outages):** The platform defaults to `DRY_RUN` mode. Production automation defaults to `SEMI_AUTO` (automated headers/rate-limits; human approval for hard quarantines). Hard auto-quarantine requires strict risk thresholds, minimum sample confidence, circuit breakers, protected allowlists, TTL expiry, and one-click rollback.
2. **Privacy & Secret Minimization at Ingestion:** Kong `http-log` emits **metadata only**—never raw request/response bodies, cookies, `Authorization` token values, or query parameter values. Client IPs are HMAC-SHA256 hashed with a server-side secret before durable storage.
3. **Defense-in-Depth Control Plane:** Kong OSS Admin API has no native RBAC/auth; it is strictly isolated to an internal Docker network reachable only by `inspection-engine` (and mTLS-wrapped in production). PostgreSQL separates the `kong` DB from `zombieapi`, and separates migrator DDL privileges from runtime DML-only privileges.
4. **Exact Stack Simplicity:** Real-time updates use **PostgreSQL `LISTEN/NOTIFY` → FastAPI SSE** and background jobs use **PostgreSQL `FOR UPDATE SKIP LOCKED`**. No mandatory Redis or Kafka dependency in the MVP.
5. **Explainable Security Decisions:** Every classification, risk score (0–100), anomaly alert, and Kong quarantine stores structured evidence (`risk_breakdown`, `evidence`, `previous_snapshot`, `reason`) so analysts understand *why* an endpoint was flagged and can safely reverse it.
6. **Built-in Kong Plugins Over Custom Hot-Path Lua:** Enforcement uses battle-tested official Kong plugins (`http-log`, `response-transformer`, `rate-limiting`, `ip-restriction`, `request-termination`) rather than custom Lua executing on every proxied request.
7. **Tamper-Evident Governance:** Every security-relevant state change writes to an append-only `audit_logs` table protected by a SHA-256 hash chain and revoked `UPDATE`/`DELETE` permissions on the runtime DB role.

---

## 3. Domain Glossary & Classification Taxonomy

### API Classifications (`ApiClassification`)

| Classification | Exact Definition | Default Quarantine Eligibility |
| --- | --- | --- |
| `DOCUMENTED` | Matches an active (`is_deprecated = false`) OpenAPI operation and has not passed a sunset date. | Never auto-quarantined (may receive anomaly alerts or manual rate limit). |
| `SHADOW` | Serves live non-`404` upstream traffic (meets minimum confidence threshold) and matches **no** registered OpenAPI operation (and is not allowlisted). | Eligible in `AUTO_ENFORCE` when risk ≥ threshold & confidence met. |
| `DEPRECATED` | Marked `deprecated: true` in an OpenAPI spec, still within its `sunset_at` grace window. | Receives `DEPRECATION_HEADERS`; manual/semi-auto escalation if abused. |
| `ZOMBIE` | Marked deprecated **and** past `sunset_at` (or explicitly retired), yet still receiving live traffic. | Eligible in `AUTO_ENFORCE` when risk ≥ threshold & not allowlisted. |
| `ORPHAN` | Present in a registered OpenAPI spec with zero legitimate traffic for > `ORPHAN_STALE_DAYS` (default `90`). | Candidate for deprecation/scheduled decommissioning; not blind auto-killed without approval. |
| `PROBE_NOISE` | Only `404`/`405` hits matching scanner/probe paths (e.g. `/.env`, `/wp-admin`, random high-entropy fuzzing). Stored in bounded probe counters, **not** as full inventory endpoints. | Ignored by quarantine engine to prevent DB/Kong pollution (anti-DoS). |
| `ALLOWLISTED` | Explicitly protected operational endpoint (e.g. `/api/v2/health`, `/readyz`). | **Hard-blocked** from auto-quarantine and manual accidental kill without removing allowlist entry first. |

### Enforcement States (`EnforcementState`) & Kong Actions (`PolicyAction`)

| Policy Action | Kong Plugin Used | Runtime Effect |
| --- | --- | --- |
| `MONITOR` | None (inherits global `http-log`) | Observe and score only; zero traffic impact. |
| `DEPRECATION_HEADERS` | `response-transformer` | Adds `Deprecation: true`, `Sunset: <http-date>`, and `Warning: 299` headers without blocking callers. |
| `RATE_LIMIT` | `rate-limiting` | Throttles endpoint traffic (e.g., 5 req/min) to blunt scraping/abuse while alerting owners. |
| `IP_ALLOWLIST` | `ip-restriction` | Restricts endpoint (e.g., internal/debug route) to approved RFC1918/corporate CIDRs. |
| `QUARANTINE` | `request-termination` | Blocks calls at the gateway with HTTP `403 Forbidden` (shadow) or `410 Gone` (zombie) and a sanitized JSON body containing only `error` and `reference_id`. |

### Enforcement Modes (`EnforcementMode`)

- **`DRY_RUN` (Default on boot):** Evaluates rules and records `DRY_RUN` policy decisions without calling mutating Kong Admin API routes.
- **`SEMI_AUTO` (Recommended production default):** Auto-applies non-destructive `DEPRECATION_HEADERS` and conservative `RATE_LIMIT` (optional), while placing `QUARANTINE` policies in `PENDING_APPROVAL` for `SECURITY_ANALYST`/`ADMIN` sign-off.
- **`AUTO_ENFORCE`:** Auto-applies `QUARANTINE` **only** when all guardrails pass: classification ∈ `{ZOMBIE, SHADOW}`, risk ≥ `AUTO_QUARANTINE_RISK_THRESHOLD` (default `85`), not allowlisted, minimum sample confidence met, and circuit breakers un-tripped (`AUTO_QUARANTINE_MAX_PER_HOUR`, `AUTO_QUARANTINE_MAX_TRAFFIC_PCT`).

### Anomaly Types (`AnomalyType`)

- `ZOMBIE_REACTIVATION` — Traffic hits a `ZOMBIE` endpoint or an endpoint dormant ≥ 7 days.
- `SHADOW_DISCOVERED` — New live `SHADOW` endpoint confirmed above noise threshold.
- `UNAUTH_2XX_ACCESS` — Request with `auth_present = false` received HTTP `2xx` on an endpoint expected to require authentication.
- `SPEC_METHOD_DRIFT` — Documented path accessed with an undocumented HTTP method returning non-405.
- `SPEC_PARAM_DRIFT` — Undocumented query parameter key(s) observed repeatedly.
- `TRAFFIC_SPIKE` — Request rate exceeds rolling baseline (EWMA / z-score > threshold).
- `AUTH_FAILURE_BURST` — Elevated `401`/`403` ratio indicating credential stuffing or BOLA/BFLA probing.
- `DOUBLE_ENCODING_ATTEMPT` — Percent-encoded path traversal/double-encoding detected during normalization.
- `KONG_POLICY_DRIFT` — Desired policy in PostgreSQL disagrees with live Kong Admin API state.
- `PROBE_STORM` — High volume of `404` scanner traffic aggregated over a short window.

### RBAC Roles

| Role | Scope |
| --- | --- |
| `VIEWER` | Read-only access to overview, endpoints, anomalies, specs, policies, and own profile. |
| `DEVELOPER` | `VIEWER` + upload OpenAPI specs for assigned `owner_team`, add triage notes, request allowlist/deprecation (cannot approve quarantine or alter global mode). |
| `SECURITY_ANALYST` | `DEVELOPER` + update anomaly triage statuses, apply `DEPRECATION_HEADERS`/`RATE_LIMIT`/`IP_ALLOWLIST`, create/approve/rollback `QUARANTINE`, manage `protected_allowlist`. |
| `ADMIN` | Full access + switch global `enforcement_mode`, manage users/roles, rotate webhook secrets, read & verify tamper-evident `audit_logs`, trigger manual reconciliation. |

---

## 4. High-Level System Architecture

```mermaid
flowchart LR
    Client["API Clients & Traffic Simulator"] -->|"HTTP :8000 / HTTPS :8443"| Kong["Kong Gateway 3.x"]
    Kong -->|"Proxied Traffic"| Upstream["Protected Upstream Services / Demo Upstream"]
    Kong -->|"http-log (metadata only + X-Telemetry-Token)"| Engine["FastAPI Inspection Engine"]
    Engine -->|"Kong Admin API (internal kong_admin_net ONLY)"| Kong
    Engine --> DB[("PostgreSQL 16 (db: zombieapi)")]
    Kong --> KongDB[("PostgreSQL 16 (db: kong)")]
    Worker["Background Worker (SKIP LOCKED)"] --> DB
    Worker -->|"Reconcile / TTL Expire / Enforce"| Kong
    DB -.->|"LISTEN/NOTIFY"| Engine
    Engine -->|"Internal API + SSE"| BFF["Next.js 15 BFF (/api/*)"]
    BFF -->|"HttpOnly SameSite=Strict Cookies + CSP"| Browser["Security Analyst Browser (:3000)"]
```

### Network Segmentation (Docker Networks)

| Network | `internal` Flag | Members | Purpose |
| --- | --- | --- | --- |
| `edge_net` | `false` | `kong`, `dashboard` (dev/ingress) | Accepts client API traffic (`:8000/:8443`) and UI traffic (`:3000`). |
| `upstream_net` | `true` | `kong`, internal upstreams | Kong-to-upstream proxy traffic only; private upstreams cannot be reached directly from the host. |
| `kong_telemetry_net` | `true` | `kong`, `inspection-engine` | Kong `http-log` delivery to `/internal/v1/telemetry/kong`. |
| `kong_admin_net` | `true` | `kong`, `inspection-engine`, `worker` | **Strictly isolated** Kong Admin API (`:8001`). Never attached to `dashboard`, `edge_net`, or upstreams. |
| `db_net` | `true` | `postgres`, `kong`, `inspection-engine`, `worker` | PostgreSQL traffic (`:5432`). Never exposed externally in staging/prod. |
| `ui_backend_net` | `true` | `dashboard`, `inspection-engine` | Next.js BFF server-side calls to `inspection-engine:8000`. |

---

## 5. End-to-End Lifecycle Summary

1. **Bootstrap:** PostgreSQL initializes two isolated logical databases (`kong`, `zombieapi`) with least-privilege roles. Kong boots and `infra/kong/bootstrap.py` registers upstream services, a **catch-all discovery route** (so unmatched paths are still observed instead of silently dropped), and the metadata-only `http-log` plugin authenticated via `X-Telemetry-Token`.
2. **Spec Registration:** Engineers upload OpenAPI 3.0/3.1 JSON/YAML specs (via Dashboard, authenticated API, or HMAC-signed CI/CD webhook). `spec_importer.py` parses operations, auth flags, query parameter allowlists, `deprecated` markers, and `sunset_at` dates.
3. **Telemetry Ingestion & Normalization:** Kong posts batched JSON metadata (no bodies/tokens/query values) to `/internal/v1/telemetry/kong`. `normalizer.py` strips trailing slashes, decodes once (flagging double-encoding), collapses dynamic IDs/UUIDs/tokens while preserving API versions (`/v1`, `/v2`), checks cardinality caps, and classifies obvious scanner `404`s as `PROBE_NOISE`.
4. **Classification & Risk Scoring:** Background worker sweeps (plus immediate triggers for high-signal events) link normalized endpoints against `spec_operations`, assign `ApiClassification`, compute an explainable 0–100 `risk_score`, and update `api_endpoints` using optimistic locking (`version`).
5. **Anomaly Detection & Live Streaming:** `anomaly_detector.py` detects zombie reactivation, unauthenticated `2xx` responses, shadow endpoint discoveries, method/param drift, and rolling rate/auth-failure spikes. PostgreSQL `NOTIFY` pushes events through FastAPI SSE to the Next.js dashboard in real time.
6. **Triage & Kong Enforcement:** Analysts triage anomalies or automated rules invoke `policy_engine.py`. After passing mode (`DRY_RUN` / `SEMI_AUTO` / `AUTO_ENFORCE`), allowlist, confidence, and circuit-breaker checks, `kong_client.py` snapshots previous Kong state and applies the corresponding official plugin (`response-transformer`, `rate-limiting`, `ip-restriction`, or `request-termination`).
7. **Reconciliation, Expiry & Audit:** The worker reconciles desired DB policy state against live Kong state every 60 seconds, expires temporary policies after TTL, and writes every event into the hash-chained append-only `audit_logs` table.

---

## 6. Canonical Risk Scoring Model (0–100)

Score is the sum of five bounded categories, capped at `100`:

| Category | Max Points | Key Factors |
| --- | --- | --- |
| Lifecycle / Classification | 35 | `ZOMBIE`: +35 · `SHADOW`: +30 · `DEPRECATED`: +18 · `ORPHAN`: +10 · `DOCUMENTED`: +0 |
| Auth Exposure | 25 | Unauth `2xx` on non-public route: +25 · Weak/deprecated auth scheme or non-TLS: +15 · Unknown auth requirement: +10 |
| Sensitive Surface Heuristics | 15 | Path/operation hints matching `admin`, `debug`, `internal`, `export`, `dump`, `reset`, `token`, `secret`, `key`, `payment`, `pii`, `users`: +10 to +15 |
| Contract Drift | 10 | Undocumented HTTP method returning `2xx`: +7 · Undocumented query parameter keys: +3 |
| Traffic & Anomaly Signals | 15 | Open `HIGH`/`CRITICAL` anomaly: +10 · Reactivation after ≥ 7 days dormancy: +8 · Active traffic spike: +5 |

**Severity Bands:** `LOW` (0–29) · `MEDIUM` (30–54) · `HIGH` (55–79) · `CRITICAL` (80–100).

---

## 7. Key Assumptions, Constraints & Non-Goals

### Assumptions
- Traffic passes through Kong Gateway (direct-to-origin bypass is blocked at the VPC/Docker network level in real deployments).
- OpenAPI 3.0/3.1 specs are the canonical contract for documented APIs (Swagger 2.0 can be converted prior to upload or added later).
- Single-organization deployment in MVP, with schemas ready to add `org_id` / PostgreSQL RLS later.
- Local development runs on Windows (PowerShell 5.1+ / Docker Desktop) or Linux/macOS with Docker Compose v2.

### Explicit Non-Goals (MVP)
- Deep payload inspection / WAF signature matching (e.g., SQLi/XSS body regexing) — belongs in a dedicated WAF/ModSecurity layer; keeping bodies out of telemetry preserves privacy and throughput.
- Automatic source-code deletion or PR generation for zombie routes (roadmap item).
- Full enterprise multi-IdP SAML/OIDC SSO in MVP (designed cleanly so an OIDC adapter can replace local Argon2id login without changing RBAC).
- High-throughput Kafka/ClickHouse analytics pipeline (PostgreSQL partitioned tables + hourly rollups handle tens of thousands of RPS-equivalent sampled telemetry comfortably for MVP).

---

## 8. Canonical Tech Stack & Versions

| Layer | Technology | Notes |
| --- | --- | --- |
| Gateway | Kong Gateway OSS 3.8+ (DB-backed) | Official image; Postgres datastore in isolated `kong` DB |
| Backend API & Worker | Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2.0 (`asyncpg`), Alembic, `httpx`, `structlog`, `argon2-cffi`, `PyJWT`, `PyYAML` (`yaml.safe_load`) | Type-checked with `mypy --strict`; linted with `ruff`; scanned with `bandit` |
| Database | PostgreSQL 16 | Separate `kong` & `zombieapi` DBs; migrator vs DML-only runtime roles; `LISTEN/NOTIFY`; `SKIP LOCKED` |
| Dashboard | Next.js 15 (App Router), React 19, TypeScript (strict), Tailwind CSS v4, Recharts, TanStack Query | BFF cookie-backed proxy (`/api/*`), standalone Docker build, strict CSP |
| Containers & CI | Docker Compose v2, GitHub Actions | Multi-stage non-root images, read-only rootfs where supported, Trivy + dependency audits |
| Demo / Testing | Synthetic FastAPI upstream + Python traffic simulator, `pytest`, `pytest-asyncio`, Playwright (optional E2E) | Strictly fake data; runs under `--profile demo` only |

---

## 9. Canonical File & Service Map

| Path | Responsibility |
| --- | --- |
| `infra/postgres/init/01-init-dbs-and-roles.sh` | Creates `kong` and `zombieapi` DBs and least-privilege DB roles from env secrets |
| `infra/kong/bootstrap.py` | Idempotently configures Kong upstream service, catch-all route, and `http-log` plugin |
| `backend/app/main.py` | FastAPI application factory, security middleware, route mounting, lifespan |
| `backend/app/worker.py` | Background `SKIP LOCKED` job queue, classifier/anomaly sweeps, Kong reconciler, TTL expiry, retention purge |
| `backend/app/services/normalizer.py` | Deterministic URL path normalizer, double-encoding detection, cardinality cap |
| `backend/app/services/policy_engine.py` | Enforcement mode gate, allowlist check, circuit breakers, Kong snapshot/rollback |
| `backend/app/core/audit.py` | Hash-chained append-only audit log writer & integrity verifier |
| `frontend/src/app/api/**` | Next.js BFF handlers keeping auth tokens strictly in `HttpOnly` cookies |
| `demo/upstream/` & `demo/simulator/` | Synthetic vulnerable/deprecated/shadow API lab (never deployed to prod) |

For step-by-step build instructions see [STEPS.md](./STEPS.md). For full SQL schemas, threat model, OWASP API Top 10 controls, and exact endpoint contracts see [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md). For coding-agent rules and invariants see [AGENTS.md](./AGENTS.md).
