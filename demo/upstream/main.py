"""Synthetic demo upstream API (STRICTLY fake data — runs only under --profile demo).

Intentionally exposes:
- Documented v2 routes (/api/v2/health, /api/v2/orders, /api/v2/orders/{order_id})
- Deprecated/Zombie v1 routes (/api/v1/orders/{order_id}, /api/v1/legacy-auth)
- Undocumented Shadow routes (/api/v1/debug/env-summary, /api/internal/export-users,
  /api/v2/admin/bulk-reset)
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Header, HTTPException

app = FastAPI(title="Synthetic Demo Upstream API", docs_url=None, redoc_url=None)

_FAKE_ORDERS: dict[int, dict[str, Any]] = {
    42: {"order_id": 42, "status": "shipped", "total_cents": 4999, "customer": "demo-alice"},
    99: {"order_id": 99, "status": "processing", "total_cents": 12900, "customer": "demo-bob"},
}


@app.get("/api/v2/health")
async def health_v2() -> dict[str, str]:
    return {"status": "ok", "service": "demo-upstream"}


@app.get("/api/v2/orders")
async def list_orders_v2(
    page: int = 1,
    limit: int = 10,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    if not authorization:
        raise HTTPException(status_code=401, detail="missing_bearer_token")
    return {"page": page, "limit": limit, "items": list(_FAKE_ORDERS.values())}


@app.get("/api/v2/orders/{order_id}")
async def get_order_v2(
    order_id: int,
    authorization: str | None = Header(default=None),
) -> dict[str, Any]:
    if not authorization:
        raise HTTPException(status_code=401, detail="missing_bearer_token")
    return _FAKE_ORDERS.get(order_id, {"order_id": order_id, "status": "demo-not-real"})


# --- Deprecated / Zombie v1 routes (intentionally missing modern auth check) ---
@app.get("/api/v1/orders/{order_id}")
async def get_order_v1_zombie(order_id: int) -> dict[str, Any]:
    return {"legacy_v1": True, "order": _FAKE_ORDERS.get(order_id, {"order_id": order_id})}


@app.post("/api/v1/legacy-auth")
async def legacy_auth_zombie() -> dict[str, str]:
    return {"note": "synthetic-deprecated-auth", "demo_token": "not-a-real-token"}


# --- Undocumented Shadow routes (strictly fake data) ---
@app.get("/api/v1/debug/env-summary")
async def shadow_debug_env() -> dict[str, str]:
    return {"mode": "synthetic-demo", "build": "0.0.0-fake", "secrets": "none-present"}


@app.get("/api/internal/export-users")
async def shadow_export_users() -> dict[str, Any]:
    return {"users": [{"id": 1, "name": "demo-user-a"}, {"id": 2, "name": "demo-user-b"}]}


@app.post("/api/v2/admin/bulk-reset")
async def shadow_bulk_reset() -> dict[str, str]:
    return {"result": "synthetic-noop"}
