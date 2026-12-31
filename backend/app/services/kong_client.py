"""Hardened async httpx client for Kong Gateway Admin API (:8001 internal only).

Only this module (invoked by policy_engine.py and reconciler.py) may mutate Kong.
Uses strictly official built-in Kong plugins and properly anchored regex routes.
"""

from __future__ import annotations

import asyncio
import json
import re
from datetime import UTC, datetime
from email.utils import format_datetime
from typing import Any

import httpx

from app.db.models.enums import ApiClassification, PolicyAction

MANAGED_TAG = "zombieapi-managed"
MAX_ROUTE_REGEX_LEN = 300

_PLACEHOLDER_PATTERNS: dict[str, str] = {
    "id": r"[0-9]+",
    "uuid": r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
    "object_id": r"[0-9a-fA-F]{24}",
    "date": r"[0-9]{4}-[0-9]{2}-[0-9]{2}",
    "token": r"[^/]+",
    "email": r"[^/]+",
}
_TEMPLATE_SEG_RE = re.compile(r"^\{([a-zA-Z0-9_]+)\}$")


class KongClientError(RuntimeError):
    """Raised when Kong Admin API rejects or fails an operation."""


def build_anchored_kong_regex(path_template: str) -> str:
    """Convert a normalized template into a safe Kong 3.x regex route path (`~/...`).

    Kong 3.x `traditional_compatible` router requires regex paths to begin with `~/`
    (implicitly anchored at path start) rather than `~^/`.
    """
    cleaned = "/" + "/".join(seg for seg in path_template.split("/") if seg)
    if cleaned == "/":
        return "~/$"

    regex_parts: list[str] = []
    for seg in cleaned.split("/")[1:]:
        match = _TEMPLATE_SEG_RE.match(seg)
        if match:
            param_name = match.group(1).lower()
            regex_parts.append(_PLACEHOLDER_PATTERNS.get(param_name, r"[^/]+"))
        else:
            regex_parts.append(re.escape(seg))

    pattern = "~/" + "/".join(regex_parts) + "/?$"
    if len(pattern) > MAX_ROUTE_REGEX_LEN:
        raise KongClientError("Generated Kong route regex exceeds maximum length.")
    return pattern


def build_kong_plugin_spec(
    *,
    action: PolicyAction,
    classification: ApiClassification,
    policy_short_id: str,
    config_overrides: dict[str, Any] | None = None,
    sunset_at: datetime | None = None,
) -> tuple[str, dict[str, Any]]:
    """Build official Kong plugin name & config for a given PolicyAction."""
    overrides = config_overrides or {}

    if action == PolicyAction.DEPRECATION_HEADERS:
        headers = ["Deprecation:true", 'Warning:299 - "Deprecated API"']
        if sunset_at is not None:
            headers.append(f"Sunset:{format_datetime(sunset_at.astimezone(UTC), usegmt=True)}")
        return (
            "response-transformer",
            {"add": {"headers": headers}},
        )

    if action == PolicyAction.RATE_LIMIT:
        minute_limit = int(overrides.get("minute", 5))
        minute_limit = max(1, min(minute_limit, 10_000))
        return (
            "rate-limiting",
            {
                "minute": minute_limit,
                "policy": "local",
                "limit_by": "ip",
                "fault_tolerant": True,
            },
        )

    if action == PolicyAction.IP_ALLOWLIST:
        allow_list = overrides.get("allow") or ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        return ("ip-restriction", {"allow": list(allow_list)})

    if action == PolicyAction.QUARANTINE:
        status_code = 410 if classification == ApiClassification.ZOMBIE else 403
        body = json.dumps(
            {
                "error": "endpoint_quarantined",
                "reference_id": policy_short_id,
            },
            separators=(",", ":"),
        )
        return (
            "request-termination",
            {
                "status_code": status_code,
                "content_type": "application/json",
                "body": body,
            },
        )

    raise KongClientError(f"Unsupported Kong enforcement action: {action.value}")


class KongAdminClient:
    """Async client encapsulating all Kong Admin API calls with bounded retries."""

    def __init__(
        self,
        *,
        base_url: str,
        tls_verify: bool = True,
        timeout_seconds: float = 5.0,
        max_retries: int = 3,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._tls_verify = tls_verify
        self._timeout = httpx.Timeout(
            connect=timeout_seconds,
            read=timeout_seconds,
            write=timeout_seconds,
            pool=timeout_seconds,
        )
        self._max_retries = max_retries

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> httpx.Response:
        last_exc: Exception | None = None
        async with httpx.AsyncClient(
            base_url=self._base_url,
            timeout=self._timeout,
            verify=self._tls_verify,
        ) as client:
            for attempt in range(self._max_retries):
                try:
                    resp = await client.request(method, path, json=json_body, params=params)
                    if resp.status_code >= 500 and attempt < self._max_retries - 1:
                        await asyncio.sleep(0.25 * (2**attempt))
                        continue
                    return resp
                except httpx.RequestError as exc:
                    last_exc = exc
                    if attempt < self._max_retries - 1:
                        await asyncio.sleep(0.25 * (2**attempt))
                        continue
                    raise KongClientError(f"Kong Admin API unreachable: {exc}") from exc
        raise KongClientError(f"Kong Admin API failed after retries: {last_exc}")

    async def health(self) -> bool:
        """Return True if Kong Admin /status reports healthy."""
        try:
            resp = await self._request("GET", "/status")
            return resp.status_code == 200
        except KongClientError:
            return False

    async def get_route_and_plugins_snapshot(self, route_name: str) -> dict[str, Any] | None:
        """Capture exact prior route and attached plugins JSON before mutating Kong."""
        resp = await self._request("GET", f"/routes/{route_name}")
        if resp.status_code == 404:
            return None
        if resp.status_code >= 400:
            raise KongClientError(f"Failed fetching Kong route snapshot ({resp.status_code}).")
        route_data = resp.json()
        plugins_resp = await self._request("GET", f"/routes/{route_name}/plugins")
        plugins_data = (
            plugins_resp.json().get("data", []) if plugins_resp.status_code == 200 else []
        )
        return {"route": route_data, "plugins": plugins_data}

    async def apply_policy(
        self,
        *,
        service_name: str,
        method: str,
        path_template: str,
        policy_id: str,
        endpoint_id: str,
        plugin_name: str,
        plugin_config: dict[str, Any],
    ) -> tuple[str, str, dict[str, Any] | None]:
        """Idempotently create/update a scoped route and plugin.

        Returns (kong_route_id, kong_plugin_id, previous_snapshot).
        """
        route_name = f"za-{endpoint_id[:12]}-{method.lower()}"
        regex_path = build_anchored_kong_regex(path_template)
        tags = [MANAGED_TAG, f"policy:{policy_id}", f"endpoint:{endpoint_id}"]

        previous_snapshot = await self.get_route_and_plugins_snapshot(route_name)

        route_resp = await self._request(
            "PUT",
            f"/services/{service_name}/routes/{route_name}",
            json_body={
                "name": route_name,
                "methods": [method.upper()],
                "paths": [regex_path],
                "strip_path": False,
                "preserve_host": False,
                "regex_priority": 1000,
                "tags": tags,
            },
        )
        if route_resp.status_code >= 400:
            raise KongClientError(f"Kong route upsert failed ({route_resp.status_code}).")
        route_id = str(route_resp.json()["id"])

        # Remove any existing managed plugin of the same name on this route to keep idempotent.
        existing_plugins_resp = await self._request("GET", f"/routes/{route_id}/plugins")
        existing_plugin_id: str | None = None
        if existing_plugins_resp.status_code == 200:
            for item in existing_plugins_resp.json().get("data", []):
                if item.get("name") == plugin_name:
                    existing_plugin_id = str(item["id"])
                    break

        plugin_payload = {
            "name": plugin_name,
            "enabled": True,
            "tags": tags,
            "config": plugin_config,
        }
        if existing_plugin_id:
            plugin_resp = await self._request(
                "PATCH", f"/plugins/{existing_plugin_id}", json_body=plugin_payload
            )
        else:
            plugin_resp = await self._request(
                "POST", f"/routes/{route_id}/plugins", json_body=plugin_payload
            )

        if plugin_resp.status_code == 409:
            # Handle race condition idempotently by fetching existing plugin ID.
            refresh_resp = await self._request("GET", f"/routes/{route_id}/plugins")
            for item in refresh_resp.json().get("data", []):
                if item.get("name") == plugin_name:
                    existing_plugin_id = str(item["id"])
                    plugin_resp = await self._request(
                        "PATCH", f"/plugins/{existing_plugin_id}", json_body=plugin_payload
                    )
                    break

        if plugin_resp.status_code >= 400:
            raise KongClientError(f"Kong plugin apply failed ({plugin_resp.status_code}).")

        plugin_id = str(plugin_resp.json()["id"])
        return route_id, plugin_id, previous_snapshot

    async def rollback_policy(
        self,
        *,
        kong_route_id: str | None,
        kong_plugin_id: str | None,
        previous_snapshot: dict[str, Any] | None,
    ) -> None:
        """Restore exact prior Kong state or remove the policy-created plugin/route."""
        if kong_plugin_id:
            del_plugin = await self._request("DELETE", f"/plugins/{kong_plugin_id}")
            if del_plugin.status_code not in {200, 204, 404}:
                raise KongClientError(f"Failed deleting Kong plugin ({del_plugin.status_code}).")

        if previous_snapshot and previous_snapshot.get("plugins") and kong_route_id:
            for prior_plugin in previous_snapshot["plugins"]:
                await self._request(
                    "POST",
                    f"/routes/{kong_route_id}/plugins",
                    json_body={
                        "name": prior_plugin["name"],
                        "enabled": prior_plugin.get("enabled", True),
                        "tags": prior_plugin.get("tags", []),
                        "config": prior_plugin.get("config", {}),
                    },
                )
        elif kong_route_id and previous_snapshot is None:
            del_route = await self._request("DELETE", f"/routes/{kong_route_id}")
            if del_route.status_code not in {200, 204, 404}:
                raise KongClientError(f"Failed deleting Kong route ({del_route.status_code}).")

    async def list_managed_plugins(self) -> list[dict[str, Any]]:
        """Return all Kong plugins tagged as zombieapi-managed."""
        resp = await self._request("GET", "/plugins", params={"tags": MANAGED_TAG})
        if resp.status_code >= 400:
            raise KongClientError(f"Failed listing Kong plugins ({resp.status_code}).")
        data = resp.json().get("data", [])
        return list(data)

    async def upsert_service(self, *, service_name: str, upstream_url: str) -> str:
        """Idempotently register or update an upstream service in Kong; return its ID."""
        resp = await self._request(
            "PUT",
            f"/services/{service_name}",
            json_body={"name": service_name, "url": upstream_url, "tags": [MANAGED_TAG]},
        )
        if resp.status_code >= 400:
            raise KongClientError(f"Failed upserting Kong service ({resp.status_code}).")
        return str(resp.json()["id"])

    async def point_catchall_to_service(self, *, service_name: str) -> str:
        """Atomically re-point the discovery catch-all route to a registered service."""
        catchall_name = "zombieapi-catchall"
        get_resp = await self._request("GET", f"/routes/{catchall_name}")
        payload: dict[str, Any] = {
            "name": catchall_name,
            "service": {"name": service_name},
            "paths": ["/"],
            "strip_path": False,
            "preserve_host": False,
            "regex_priority": -100,
            "tags": [MANAGED_TAG, "discovery-catchall"],
        }
        if get_resp.status_code == 200:
            resp = await self._request("PATCH", f"/routes/{catchall_name}", json_body=payload)
        else:
            resp = await self._request(
                "PUT", f"/services/{service_name}/routes/{catchall_name}", json_body=payload
            )
        if resp.status_code >= 400:
            raise KongClientError(f"Failed updating Kong catch-all route ({resp.status_code}).")
        return str(resp.json()["id"])

    async def get_catchall_service_name(self) -> str | None:
        """Return the Kong service name currently attached to zombieapi-catchall."""
        resp = await self._request("GET", "/routes/zombieapi-catchall")
        if resp.status_code != 200:
            return None
        svc_ref = resp.json().get("service")
        if not isinstance(svc_ref, dict) or not svc_ref.get("id"):
            return None
        svc_resp = await self._request("GET", f"/services/{svc_ref['id']}")
        if svc_resp.status_code != 200:
            return None
        name = svc_resp.json().get("name")
        return str(name) if name else None
