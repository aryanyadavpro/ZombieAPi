# PROJECT_GUIDE.md — Visual Reading Guide to Zombie API Discovery & Defence Platform

> **Start here if you want to understand the whole project visually in 5 minutes.**
>
> Deep-dive technical docs:
> [README.md](./README.md) · [CONTEXT.md](./CONTEXT.md) · [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md) · [STEPS.md](./STEPS.md) · [AGENTS.md](./AGENTS.md)

---

## 1. The Big Picture (At a Glance)

Think of the platform as a **security control room connected to your API's front reception desk**:

| Analogy | Real Component | Plain-English Job |
| --- | --- | --- |
| Front Reception Desk | **Kong Gateway 3.x** | Sees every request entering; logs metadata only; enforces locks |
| Inspector Room | **FastAPI + Background Worker** | Normalizes URLs, compares against OpenAPI specs, scores risk `0–100` |
| Building Filing Cabinet | **PostgreSQL 16** | Stores inventory, metrics, job queue, live alerts, and tamper-proof audit log |
| Live Alert Board | **Next.js 15 Dashboard (BFF)** | Shows real-time alerts & one-click Quarantine / Rollback controls |
| Practice Building | **Demo Upstream + Simulator** | Fake `v2`, zombie `v1`, shadow routes & bot scans under `--profile demo` |

```mermaid
flowchart LR
    classDef ext fill:#1e3a8a,stroke:#60a5fa,color:#ffffff,stroke-width:2px
    classDef gw fill:#0f766e,stroke:#2dd4bf,color:#ffffff,stroke-width:2px
    classDef api fill:#4338ca,stroke:#818cf8,color:#ffffff,stroke-width:2px
    classDef db fill:#166534,stroke:#4ade80,color:#ffffff,stroke-width:2px
    classDef wk fill:#92400e,stroke:#fbbf24,color:#ffffff,stroke-width:2px
    classDef ui fill:#6b21a8,stroke:#c084fc,color:#ffffff,stroke-width:2px
    classDef up fill:#334155,stroke:#94a3b8,color:#ffffff,stroke-width:1.5px

    subgraph EDGE["External / Edge"]
        C["API Clients & Attackers"]:::ext
        B["Analyst Browser (:3000)"]:::ui
    end

    subgraph INTERNAL["Isolated Internal Docker Networks (Zero Public DB / Admin Ports)"]
        K["Kong Gateway 3.x\nProxy :8000 / :8443"]:::gw
        U["Upstream APIs\n(upstream_net only)"]:::up
        E["FastAPI Engine\n(Ingest, Policy, SSE)"]:::api
        W["Background Worker\n(SKIP LOCKED)"]:::wk
        PG[("PostgreSQL 16\nzombieapi + kong DBs")]:::db
    end

    C -->|"HTTP / HTTPS"| K
    K -->|"proxy"| U
    K -->|"http-log (metadata only)"| E
    E -.->|"Admin API :8001 (internal)"| K
    W -.->|"60s drift reconcile"| K
    E -->|"SQL + NOTIFY"| PG
    W -->|"sweeps & jobs"| PG
    K -.->|"kong_user (isolated DB)"| PG
    B <-->|"HttpOnly Cookie + SSE"| E
```

---

## 2. How a Real Attack Gets Caught & Quarantined (Visual Timeline)

Watch what happens when someone calls the retired **`GET /api/v1/orders/42`** **without authentication**:

```mermaid
sequenceDiagram
    autonumber
    actor Caller as Caller / Attacker
    participant Kong as Kong Gateway (:8000)
    participant API as Upstream Service
    participant Eng as FastAPI Engine
    participant DB as PostgreSQL 16
    participant UI as Next.js Dashboard

    Caller->>Kong: GET /api/v1/orders/42 (no Auth header)
    Kong->>API: Catch-all route forwards request
    API-->>Kong: 200 OK (forgot to shut down v1!)
    Kong-->>Caller: 200 OK
    Kong->>Eng: Async http-log (NO body, NO cookies, auth_present=false)
    Eng->>Eng: Hash IP + normalize -> /api/v1/orders/{id} (keep v1!)
    Eng->>DB: Save telemetry & trigger sweep
    DB-->>UI: NOTIFY -> Live SSE alert (ZOMBIE · 80/100 CRITICAL)
    UI->>Eng: Analyst clicks Approve Quarantine
    Eng->>Kong: Admin API adds anchored route + request-termination (410)
    Caller->>Kong: GET /api/v1/orders/99
    Kong-->>Caller: 410 Gone (endpoint_quarantined)
    Caller->>Kong: GET /api/v2/orders/42
    Kong-->>Caller: 200 OK (active v2 untouched!)
```

### Real Examples of Path Normalization

| Raw Request Hit | What Platform Stores | Label & Outcome |
| --- | --- | --- |
| `GET /api/v2/orders/42` | `GET /api/v2/orders/{order_id}` | `DOCUMENTED` · `LOW` (matches active v2 spec) |
| `GET /api/v1/orders/99` | `GET /api/v1/orders/{id}` | `ZOMBIE` · `CRITICAL` (**`v1` kept distinct from `v2`!**) |
| `GET /api/v1/users/550e8400-e293-...` | `GET /api/v1/users/{uuid}` | Prevents duplicate rows from millions of IDs |
| `GET /api/internal/export-users?dump=all` | `GET /api/internal/export-users` (key: `dump` only) | `SHADOW` · `CRITICAL` (value `"all"` discarded!) |
| `GET /.env` → `404` | Bucketed probe counter only | `PROBE_NOISE` (ignored — no inventory spam) |

---

## 3. Classification Decision Tree

```mermaid
flowchart TD
    classDef yes fill:#166534,stroke:#4ade80,color:#ffffff
    classDef warn fill:#92400e,stroke:#fbbf24,color:#ffffff
    classDef bad fill:#991b1b,stroke:#f87171,color:#ffffff
    classDef info fill:#1e40af,stroke:#60a5fa,color:#ffffff
    classDef mute fill:#334155,stroke:#94a3b8,color:#ffffff

    Start["Normalized Endpoint"] --> Q1{"In Protected Allowlist?"}
    Q1 -->|Yes| Allow["ALLOWLISTED\n(Auto-quarantine BLOCKED)"]:::yes
    Q1 -->|No| Q2{"Scanner 404/405\nnoise only?"}
    Q2 -->|Yes| Probe["PROBE_NOISE\n(Counter only)"]:::mute
    Q2 -->|No| Q3{"Matches an\nOpenAPI Spec?"}
    Q3 -->|No| Shadow["SHADOW API\n(Undocumented & live!)"]:::bad
    Q3 -->|Yes| Q4{"Marked deprecated?"}
    Q4 -->|No| Q5{"Zero hits > 90 days?"}
    Q5 -->|Yes| Orphan["ORPHAN\n(Safe-retire candidate)"]:::warn
    Q5 -->|No| Doc["DOCUMENTED\n(Healthy & expected)"]:::info
    Q4 -->|Yes| Q6{"Past sunset_at date?"}
    Q6 -->|No| Dep["DEPRECATED\n(Inside grace window)"]:::warn
    Q6 -->|Yes| Zombie["ZOMBIE API\n(Retired yet still live!)"]:::bad
```

---

## 4. Visual Risk Score Breakdown (`0–100`)

Worked example for unauthenticated **`GET /api/v1/orders/42`** → **`80 / 100` (`CRITICAL`)**:

```xychart-beta
    title "Risk Score Contribution (Worked Zombie Example = 80/100)"
    x-axis ["Lifecycle", "Auth Exposure", "Sensitive Path", "Contract Drift", "Anomalies"]
    y-axis "Points" 0 --> 40
    bar [35, 25, 10, 0, 10]
```

| Score Band | Severity | Typical Action |
| --- | --- | --- |
| `0 – 29` | `LOW` | Monitor & record baseline metrics |
| `30 – 54` | `MEDIUM` | Flag in inventory; suggest spec cleanup or headers |
| `55 – 79` | `HIGH` | Alert triage queue; consider `DEPRECATION_HEADERS` / `RATE_LIMIT` |
| `80 – 100` | `CRITICAL` | Immediate triage; `QUARANTINE` candidate (`410 Gone` / `403 Forbidden`) |

### 3 Safety Modes (Zero Accidental Outages)

```mermaid
flowchart LR
    classDef dry fill:#166534,stroke:#4ade80,color:#ffffff
    classDef semi fill:#1e40af,stroke:#60a5fa,color:#ffffff
    classDef auto fill:#991b1b,stroke:#f87171,color:#ffffff

    M1["DRY_RUN (Default on Boot)\nSimulate only · Zero Kong edits"]:::dry
    M2["SEMI_AUTO (Prod Recommended)\nAuto headers/limits · Human approves Quarantine"]:::semi
    M3["AUTO_ENFORCE (Mature Setup)\nAuto-quarantine ZOMBIE/SHADOW >= 85\nProtected allowlist + circuit breakers"]:::auto

    M1 -->|"After baseline tuned"| M2 -->|"After allowlist verified"| M3
```

---

## 5. Tech Stack Map

```mermaid
flowchart TB
    classDef ui fill:#6b21a8,stroke:#c084fc,color:#ffffff
    classDef be fill:#4338ca,stroke:#818cf8,color:#ffffff
    classDef gw fill:#0f766e,stroke:#2dd4bf,color:#ffffff
    classDef db fill:#166534,stroke:#4ade80,color:#ffffff
    classDef ops fill:#334155,stroke:#94a3b8,color:#ffffff

    subgraph L1["UI & Browser Layer"]
        UI["Next.js 15 · React 19 · TypeScript · Tailwind v4 · Recharts · TanStack Query"]:::ui
    end
    subgraph L2["Inspection & Security Layer"]
        BE["Python 3.12 · FastAPI · Pydantic v2 · SQLAlchemy 2.0 · Alembic · httpx · Argon2id · PyJWT"]:::be
    end
    subgraph L3["Gateway Enforcement Layer"]
        GW["Kong Gateway 3.8+ OSS · Catch-All Route · Built-in Official Plugins"]:::gw
    end
    subgraph L4["Storage, Queue & Event Bus (No Redis/Kafka Needed!)"]
        DB["PostgreSQL 16 (Inventory + SKIP LOCKED Queue + LISTEN/NOTIFY + Isolated Kong DB)"]:::db
    end
    subgraph L5["Packaging, Testing & Demo"]
        OPS["Docker Compose v2 (6 Networks) · ruff · mypy · bandit · pytest · Trivy · Demo Lab"]:::ops
    end

    L1 --> L2 --> L3 --> L4
    L2 --> L4
    L5 -.-> L1 & L2 & L3 & L4
```

| Layer | Key Choice | Why It Wins Here |
| --- | --- | --- |
| **Gateway** | Kong OSS 3.8+ | Dynamic runtime quarantine via official plugins — no risky custom Lua |
| **Backend** | Python 3.12 + FastAPI | Async telemetry ingestion, strict Pydantic validation, rich security ecosystem |
| **Database** | PostgreSQL 16 | Does **4 jobs in 1** (data, job queue, live SSE bus, isolated Kong DB) |
| **Dashboard** | Next.js 15 (BFF) | Keeps auth tokens hidden inside `HttpOnly; SameSite=Strict` cookies |
| **Testing / CI** | `ruff`, `mypy`, `bandit`, `pytest`, Trivy | Catches bugs, SAST flaws, secrets & vulnerable images automatically |

---

## 6. Folder Structure Map

```text
c:\zombieapi\
├── 📄 Docs (Root)          → README.md · PROJECT_GUIDE.md · CONTEXT.md · IMPLEMENTATION_PLAN.md · STEPS.md · AGENTS.md
├── ⚙️ Runtime & Secrets    → .env.example · .gitignore · docker-compose.{yml,dev.yml,demo.yml}
├── 🛠️ scripts/             → dev.ps1 · seed-demo.py · verify-audit-chain.py
├── 🏗️ infra/
│   ├── postgres/init/      → 01-init-dbs-and-roles.sh (separate kong & zombieapi DBs + roles)
│   ├── kong/               → bootstrap.py (catch-all route + safe http-log plugin)
│   └── demo/               → openapi-v1.yaml (deprecated) · openapi-v2.yaml (active)
├── 🐍 backend/
│   ├── alembic/versions/   → Versioned database migrations (forward & rollback)
│   ├── app/
│   │   ├── core/           → security · audit · redaction · rate_limit · ssrf
│   │   ├── db/models/      → All 15 SQLAlchemy 2.0 tables
│   │   ├── services/       → normalizer · telemetry_ingest · spec_importer · classifier
│   │   │                     risk_scorer · anomaly_detector · kong_client · policy_engine
│   │   │                     reconciler · event_bus
│   │   ├── api/            → internal/telemetry.py + v1/{auth,dashboard,endpoints,anomalies,policies,specs,audit,events}.py
│   │   └── main.py · config.py · worker.py
│   └── tests/              → unit/ · integration/ · security/
├── 🖥️ frontend/src/
│   ├── middleware.ts       → Nonce CSP, security headers & login gate
│   ├── app/api/            → BFF cookie proxy (auth · proxy · events/stream)
│   ├── app/(dashboard)/    → 8 views: Overview · Inventory · Detail · Anomalies · Policies · Specs · Audit · Settings
│   └── components/ · lib/ · types/
├── 🧪 demo/                → upstream/main.py (fake APIs) · simulator/simulate.py (safe traffic)
└── 🤖 .github/workflows/   → ci.yml (automated lint, type, test & security scans)
```

> [!TIP]
> **Quick Navigation:**
> Normalizing URLs → `backend/app/services/normalizer.py` ·
> Quarantine rules → `backend/app/services/policy_engine.py` ·
> Audit tamper check → `backend/app/core/audit.py` ·
> Cookie auth proxy → `frontend/src/app/api/auth/[...path]/route.ts`

---

## 7. Security Visual Summary (5 Rings + Privacy Gate)

```text
+-------------------------------+       +-------------------------------+
|    KEPT (Safe Metadata)       |       |    STRIPPED (Never Stored)    |
+-------------------------------+       +-------------------------------+
|  [OK] Method & template path  |       |  [X] Request/response bodies  |
|  [OK] Status & latency (ms)   |       |  [X] Authorization tokens     |
|  [OK] auth_present & scheme   |       |  [X] Cookies & API key values |
|  [OK] Query param KEYS only   |       |  [X] Query param VALUES       |
|  [OK] HMAC-SHA256 IP hash     |       |  [X] Plaintext raw client IPs |
+-------------------------------+       +-------------------------------+
```

```mermaid
flowchart LR
    R1["Ring 1: Browser & BFF\nCSP · HttpOnly · CSRF"] --> R2["Ring 2: Gateway & Nets\n6 Networks · Hidden :8001"]
    R2 --> R3["Ring 3: Auth & API\nArgon2id · RBAC · extra=forbid"]
    R3 --> R4["Ring 4: Safe Parsing\nSQL Params · SSRF · YAML Cap"]
    R4 --> R5["Ring 5: Anti-Outage\nDRY_RUN · Breakers · Rollback"]
```

**Tamper-Evident Audit Chain:** Every security action appends a SHA-256 fingerprint linked to the previous row (`Row #1 a91f... → Row #2 prev:a91f...`), and `zombieapi_app` has `UPDATE` and `DELETE` revoked at the PostgreSQL level.

---

## 8. Build Steps Roadmap (`Phase 0 → Phase 9`)

```mermaid
flowchart LR
    classDef p fill:#1e293b,stroke:#60a5fa,color:#ffffff
    classDef endp fill:#166534,stroke:#4ade80,color:#ffffff

    P0["P0: Prep & Secrets"]:::p --> P1["P1: Infra & 6 Nets"]:::p --> P2["P2: Core & 15 Tables"]:::p --> P3["P3: Normalizer & Spec"]:::p --> P4["P4: Brain & Worker"]:::p
    P4 --> P5["P5: Kong Control Plane"]:::p --> P6["P6: REST API & Auth"]:::p --> P7["P7: Next.js BFF UI"]:::p --> P8["P8: Live Demo E2E"]:::endp --> P9["P9: CI/CD & Harden"]:::endp
```

| Phase | What You Build | Done When |
| --- | --- | --- |
| **0** | Secrets, `.env.example`, `.gitignore` | Strong CSPRNG secrets exist locally & `.env` is ignored |
| **1** | Postgres init script + 3 Compose files (6 networks) | `postgres` healthy; zero public `:5432` or `:8001` |
| **2** | `config.py`, core security, 15 models, Alembic migrations | Upgrade/downgrade clean; app role can't edit `audit_logs` |
| **3** | Normalizer, OpenAPI importer, Kong telemetry endpoint | IDs collapse, `v1/v2` stay, secrets stripped, SSRF blocked |
| **4** | Classifier, risk scorer, anomaly rules, `NOTIFY` & worker | Concurrent workers safe; live SSE events < 1s |
| **5** | `bootstrap.py`, `kong_client.py`, `policy_engine.py`, `reconciler.py` | Real Kong quarantines (`410`) and rolls back (`200`) |
| **6** | All `/api/v1/*` routes, Argon2id auth, lockout, RBAC | 100% security test suite green |
| **7** | 8 Next.js screens + cookie BFF + CSP/CSRF | Build green; zero JWTs in `localStorage` |
| **8** | Synthetic demo lab + `openapi-v1/v2` simulation | Live zombie/shadow discovery → quarantine → rollback → chain `VALID` |
| **9** | GitHub Actions CI + prod TLS/mTLS checklist | Automated lint, test, SAST, Trivy & gitleaks passing |

> [!IMPORTANT]
> Ready to follow exact commands? Open [STEPS.md](./STEPS.md). Want full SQL schemas, API tables & STRIDE/OWASP matrices? Open [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md).
