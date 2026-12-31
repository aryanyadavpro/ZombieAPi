# Security Policy

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** (`Security → Advisories → Report a vulnerability`) or contact the repository maintainer directly. Include:
- Affected component/file path
- Steps to reproduce (or a sanitized PoC)
- Impact assessment

You should expect an initial acknowledgment within 72 hours.

## Supported Versions

| Version / Branch | Security Updates |
| --- | --- |
| `main` | Supported |

## Core Security Invariants

This platform enforces the following guarantees across all production deployments:

- **Metadata-only telemetry:** Request/response bodies, `Cookie`, `Authorization`, API key values, and query parameter values are never captured or persisted. Client IPs are HMAC-SHA256 hashed.
- **Kong Admin isolation:** Kong Admin (`:8001`) and PostgreSQL (`:5432`) are never exposed to host ports in base/production Compose stacks.
- **Fail-closed startup:** Missing, short (<32 byte), or placeholder secrets prevent startup; `APP_ENV=production` additionally requires `COOKIE_SECURE=true`, `ALLOW_PRIVATE_OPENAPI_URLS=false`, and `https://` `CORS_ALLOWED_ORIGINS`.
- **Browser token hygiene:** JWT access and refresh tokens live solely in `HttpOnly; SameSite=Strict` cookies via Next.js BFF routes (`frontend/src/app/api/**`).
- **Tamper-evident audit chain:** `audit_logs` is append-only (PostgreSQL `zombieapi_app` has no `UPDATE`/`DELETE`/`TRUNCATE` privileges) and hash-chained.
- **Anti-outage enforcement:** `DEFAULT_ENFORCEMENT_MODE` defaults to `DRY_RUN`, with protected allowlist checks, confidence gates, circuit breakers, snapshots, and rollback.
