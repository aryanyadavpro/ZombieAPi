"""Idempotent Kong Gateway bootstrapper for Zombie API Discovery & Defence Platform.

Configures:
1. Target upstream service (e.g., demo-upstream -> http://demo-upstream:9000)
2. Low-priority catch-all discovery route (`zombieapi-catchall`, regex_priority=-100)
   so undocumented shadow and retired routes still hit Kong and emit telemetry.
3. Global metadata-only `http-log` plugin posting sanitized JSON events to
   `http://inspection-engine:8000/internal/v1/telemetry/kong` with `X-Telemetry-Token`.

Privacy guarantee:
`custom_fields_by_lua` explicitly nulls raw `request`/`response` objects and emits ONLY
safe metadata (never request/response bodies, Authorization values, cookies, or query values).
"""

from __future__ import annotations

import asyncio
import os
import sys
from typing import Any

import httpx

CATCHALL_ROUTE_NAME = "zombieapi-catchall"
HTTP_LOG_TAG = "zombieapi-telemetry"

# Emits ONLY safe metadata and strips default Kong request/response headers/querystrings.
SAFE_LUA_META_FILTER = (
    "local req = kong.request; "
    "local headers = req.get_headers(50) or {}; "
    "local auth = headers['authorization']; "
    "local apikey = headers['x-api-key']; "
    "local scheme = 'none'; "
    "if auth and type(auth) == 'string' then "
    "  local lower = string.lower(auth); "
    "  if string.find(lower, '^bearer ') then scheme = 'bearer' "
    "  elseif string.find(lower, '^basic ') then scheme = 'basic' "
    "  else scheme = 'other' end "
    "elseif apikey then scheme = 'apikey' end; "
    "local qkeys = {}; "
    "local qargs = req.get_query(32) or {}; "
    "for k, _ in pairs(qargs) do qkeys[#qkeys + 1] = tostring(k):sub(1, 64) end; "
    "local matched = kong.router.get_route(); "
    "local svc = kong.router.get_service(); "
    "return { "
    "  method = req.get_method(), "
    "  raw_path = req.get_path(), "
    "  status_code = kong.response.get_status(), "
    "  latency_ms = (ngx.now() - ngx.req.start_time()) * 1000, "
    "  client_ip = kong.client.get_forwarded_ip(), "
    "  user_agent = (headers['user-agent'] or ''):sub(1, 160), "
    "  auth_present = (auth ~= nil or apikey ~= nil), "
    "  auth_scheme = scheme, "
    "  query_param_keys = qkeys, "
    "  response_bytes = tonumber(kong.response.get_header('content-length')) or 0, "
    "  is_tls = (req.get_scheme() == 'https'), "
    "  matched_kong_route = matched and matched.name or nil, "
    "  service_name = svc and svc.name or nil, "
    "  request_id = headers['x-request-id'] or ngx.var.request_id, "
    "  observed_at = ngx.utctime() "
    "}"
)


def _require_env(name: str, default: str | None = None) -> str:
    value = os.getenv(name, default)
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


async def ensure_service(
    client: httpx.AsyncClient, service_name: str, upstream_url: str
) -> dict[str, Any]:
    """Create or update the protected upstream service in Kong."""
    resp = await client.put(
        f"/services/{service_name}",
        json={"name": service_name, "url": upstream_url, "tags": ["zombieapi-managed"]},
    )
    resp.raise_for_status()
    return resp.json()  # type: ignore[no-any-return]


async def ensure_catchall_route(
    client: httpx.AsyncClient, service_name: str
) -> dict[str, Any]:
    """Ensure the low-priority catch-all route exists for passive API discovery."""
    resp = await client.put(
        f"/services/{service_name}/routes/{CATCHALL_ROUTE_NAME}",
        json={
            "name": CATCHALL_ROUTE_NAME,
            "paths": ["/"],
            "strip_path": False,
            "preserve_host": False,
            "regex_priority": -100,
            "tags": ["zombieapi-managed", "discovery-catchall"],
        },
    )
    resp.raise_for_status()
    return resp.json()  # type: ignore[no-any-return]


async def ensure_http_log_plugin(
    client: httpx.AsyncClient, telemetry_url: str, telemetry_token: str
) -> dict[str, Any]:
    """Create or update the global metadata-only Kong http-log plugin."""
    list_resp = await client.get("/plugins", params={"tags": HTTP_LOG_TAG})
    list_resp.raise_for_status()
    existing = list_resp.json().get("data", [])

    payload: dict[str, Any] = {
        "name": "http-log",
        "enabled": True,
        "tags": ["zombieapi-managed", HTTP_LOG_TAG],
        "config": {
            "http_endpoint": telemetry_url,
            "method": "POST",
            "content_type": "application/json",
            "timeout": 3000,
            "keepalive": 60000,
            "retry_count": 3,
            "queue": {
                "max_batch_size": 50,
                "max_coalescing_delay": 2,
            },
            "headers": {"X-Telemetry-Token": telemetry_token},
            "custom_fields_by_lua": {
                "zombieapi_meta": SAFE_LUA_META_FILTER,
                # Explicitly wipe default Kong verbose objects so secrets never leave Kong.
                "request": "return nil",
                "response": "return nil",
                "client_ip": "return nil",
            },
        },
    }

    if existing:
        plugin_id = existing[0]["id"]
        resp = await client.patch(f"/plugins/{plugin_id}", json=payload)
    else:
        resp = await client.post("/plugins", json=payload)
    resp.raise_for_status()
    return resp.json()  # type: ignore[no-any-return]


async def bootstrap() -> None:
    admin_url = _require_env("KONG_ADMIN_URL", "http://kong:8001").rstrip("/")
    service_name = _require_env("KONG_UPSTREAM_NAME", "demo-upstream")
    upstream_url = _require_env("KONG_UPSTREAM_URL", "http://demo-upstream:9000")
    telemetry_url = _require_env(
        "TELEMETRY_ENDPOINT_URL",
        "http://inspection-engine:8000/internal/v1/telemetry/kong",
    )
    telemetry_token = _require_env("TELEMETRY_INGEST_TOKEN")

    timeout = httpx.Timeout(connect=5.0, read=10.0, write=10.0, pool=5.0)
    async with httpx.AsyncClient(base_url=admin_url, timeout=timeout) as client:
        service = await ensure_service(client, service_name, upstream_url)
        route = await ensure_catchall_route(client, service_name)
        plugin = await ensure_http_log_plugin(client, telemetry_url, telemetry_token)
        print(
            f"Kong bootstrap complete: service={service['name']} ({service['id']}), "
            f"route={route['name']}, http-log-plugin={plugin['id']}"
        )


if __name__ == "__main__":
    try:
        asyncio.run(bootstrap())
    except Exception as exc:  # pragma: no cover - CLI entrypoint
        print(f"Kong bootstrap failed: {exc}", file=sys.stderr)
        sys.exit(1)
