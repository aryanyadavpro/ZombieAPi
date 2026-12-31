"""Privacy-preserving Kong http-log telemetry ingestion service."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.core.security import hash_client_ip
from app.db.models.entities import (
    ApiEndpoint,
    ApiService,
    SpecOperation,
    TelemetryEvent,
)
from app.db.models.enums import AnomalyType, ApiClassification, EnvTier, RiskSeverity
from app.services.anomaly_detector import AnomalyCandidate, upsert_anomaly
from app.services.normalizer import normalize_path

_ALLOWED_AUTH_SCHEMES = frozenset({"none", "bearer", "basic", "apikey", "other"})


class KongTelemetryMeta(BaseModel):
    """Strict metadata-only telemetry schema — never stores bodies, cookies, or tokens."""

    model_config = ConfigDict(extra="ignore")

    method: str = Field(min_length=3, max_length=10)
    raw_path: str = Field(min_length=1, max_length=2048)
    status_code: int = Field(ge=100, le=599)
    latency_ms: float = Field(default=0.0, ge=0.0, le=600_000.0)
    client_ip: str | None = Field(default=None, max_length=64)
    user_agent: str | None = Field(default=None, max_length=512)
    auth_present: bool = False
    auth_scheme: str | None = Field(default="none", max_length=24)
    query_param_keys: list[str] = Field(default_factory=list, max_length=64)
    response_bytes: int = Field(default=0, ge=0)
    is_tls: bool = False
    matched_kong_route: str | None = Field(default=None, max_length=128)
    service_name: str | None = Field(default=None, max_length=100)
    request_id: str | None = Field(default=None, max_length=64)
    observed_at: str | None = None

    @field_validator("query_param_keys", mode="before")
    @classmethod
    def coerce_empty_lua_table(cls, value: Any) -> list[str]:
        """Lua cjson encodes empty tables `{}` as JSON objects instead of arrays `[]`."""
        if not value or isinstance(value, dict):
            return []
        if isinstance(value, list):
            return [str(v)[:64] for v in value[:64]]
        return []


class KongLogEnvelope(BaseModel):
    """Kong http-log JSON entry containing sanitized `zombieapi_meta` only."""

    model_config = ConfigDict(extra="ignore")

    zombieapi_meta: KongTelemetryMeta | None = None


def _parse_observed_at(raw: str | None) -> datetime:
    if not raw:
        return datetime.now(UTC)
    text_val = raw.strip().replace(" ", "T")
    if text_val.endswith("Z"):
        text_val = text_val[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text_val)
    except ValueError:
        return datetime.now(UTC)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


async def emit_dashboard_event(session: AsyncSession, payload: dict[str, Any]) -> None:
    """Publish a compact JSON event via PostgreSQL NOTIFY for SSE streaming."""
    encoded = json.dumps(payload, separators=(",", ":"), default=str)[:7000]
    await session.execute(
        text("SELECT pg_notify('dashboard_events', :payload)"), {"payload": encoded}
    )


async def _get_or_create_service(
    session: AsyncSession, service_name: str, settings: Settings
) -> ApiService:
    res = await session.execute(select(ApiService).where(ApiService.name == service_name))
    service = res.scalar_one_or_none()
    if service is not None:
        return service

    configured_name = settings.kong_upstream_name.strip()
    configured_url = settings.kong_upstream_url.strip()
    host = (
        configured_url
        if configured_url and configured_name and service_name == configured_name
        else "unregistered://pending-sync"
    )
    service = ApiService(
        name=service_name[:100],
        host=host,
        environment=EnvTier.DEV if settings.app_env == "development" else EnvTier.PROD,
        is_active=True,
    )
    session.add(service)
    await session.flush()
    return service


async def ingest_kong_batch(
    session: AsyncSession,
    envelopes: list[KongLogEnvelope],
    settings: Settings,
) -> dict[str, int]:
    """Validate, sanitize, normalize, and store a batch of Kong metadata events."""
    ingested = 0
    probes = 0
    capped = 0

    spec_cache: dict[tuple[uuid.UUID, str], list[str]] = {}
    service_cache: dict[str, ApiService] = {}

    for env in envelopes:
        meta = env.zombieapi_meta
        if meta is None:
            continue

        svc_name = (meta.service_name or settings.kong_upstream_name or "unassigned").strip()[:100]
        service = service_cache.get(svc_name)
        if service is None:
            service = await _get_or_create_service(session, svc_name, settings)
            service_cache[svc_name] = service

        method = meta.method.upper().strip()[:10]
        cache_key = (service.id, method)
        templates = spec_cache.get(cache_key)
        if templates is None:
            tpl_res = await session.execute(
                select(SpecOperation.path_template).where(
                    SpecOperation.service_id == service.id,
                    SpecOperation.method == method,
                )
            )
            templates = [str(row[0]) for row in tpl_res.all()]
            spec_cache[cache_key] = templates

        norm = normalize_path(
            meta.raw_path,
            status_code=meta.status_code,
            spec_templates=templates,
            extra_query_keys=meta.query_param_keys,
        )

        ip_hash = hash_client_ip(
            meta.client_ip, settings.telemetry_hmac_salt_secret.get_secret_value()
        )
        auth_scheme = (meta.auth_scheme or "none").lower()
        if auth_scheme not in _ALLOWED_AUTH_SCHEMES:
            auth_scheme = "other"

        observed_at = _parse_observed_at(meta.observed_at)
        blocked_by_policy = (
            meta.matched_kong_route is not None
            and meta.matched_kong_route.startswith("za-")
            and meta.status_code in {403, 410, 429}
        )

        endpoint_id: uuid.UUID | None = None
        if norm.is_probe:
            probes += 1
            service.probe_count_window += 1
        else:
            ep_res = await session.execute(
                select(ApiEndpoint).where(
                    ApiEndpoint.service_id == service.id,
                    ApiEndpoint.method == method,
                    ApiEndpoint.path_template == norm.normalized_path,
                )
            )
            endpoint = ep_res.scalar_one_or_none()

            if endpoint is None:
                count_res = await session.execute(
                    select(func.count(ApiEndpoint.id)).where(ApiEndpoint.service_id == service.id)
                )
                current_count = int(count_res.scalar_one() or 0)
                if current_count >= settings.endpoint_cardinality_cap:
                    capped += 1
                    await upsert_anomaly(
                        session,
                        service_id=service.id,
                        endpoint_id=None,
                        candidate=AnomalyCandidate(
                            anomaly_type=AnomalyType.PROBE_STORM,
                            severity=RiskSeverity.CRITICAL,
                            title=f"Endpoint cardinality cap reached on {service.name}",
                            description=(
                                f"Refused creating new endpoint rows past cap "
                                f"({settings.endpoint_cardinality_cap}) to prevent DB exhaustion."
                            ),
                            dedup_key=f"cardinality_cap:{service.id}",
                            evidence={"cap": settings.endpoint_cardinality_cap},
                        ),
                    )
                else:
                    endpoint = ApiEndpoint(
                        service_id=service.id,
                        method=method,
                        path_template=norm.normalized_path,
                        classification=ApiClassification.SHADOW,
                        first_seen_at=observed_at,
                        last_seen_at=observed_at,
                        total_requests=0,
                        observed_query_keys=[],
                        observed_status_codes={},
                    )
                    session.add(endpoint)
                    await session.flush()

            if endpoint is not None:
                endpoint_id = endpoint.id
                endpoint.total_requests += 1
                if meta.auth_present:
                    endpoint.auth_seen_count += 1
                elif 200 <= meta.status_code < 300:
                    endpoint.unauth_2xx_count += 1
                if 400 <= meta.status_code < 500:
                    endpoint.error_4xx_count += 1
                elif meta.status_code >= 500:
                    endpoint.error_5xx_count += 1

                merged_keys = sorted(set(endpoint.observed_query_keys) | set(norm.query_param_keys))
                endpoint.observed_query_keys = merged_keys[:64]

                status_map = dict(endpoint.observed_status_codes)
                code_key = str(meta.status_code)
                status_map[code_key] = int(status_map.get(code_key, 0)) + 1
                endpoint.observed_status_codes = status_map
                endpoint.last_seen_at = observed_at
                endpoint.version += 1

        event = TelemetryEvent(
            observed_at=observed_at,
            service_id=service.id,
            endpoint_id=endpoint_id,
            request_id=(meta.request_id or "")[:64] or None,
            method=method,
            raw_path_sanitized=norm.raw_path_sanitized,
            normalized_path=norm.normalized_path,
            status_code=meta.status_code,
            latency_ms=int(max(0.0, meta.latency_ms)),
            client_ip_hash=ip_hash,
            user_agent_truncated=(meta.user_agent or "")[:160] or None,
            auth_present=meta.auth_present,
            auth_scheme=auth_scheme,
            query_param_keys=list(norm.query_param_keys),
            response_bytes=meta.response_bytes,
            is_tls=meta.is_tls,
            matched_kong_route=meta.matched_kong_route,
            is_probe=norm.is_probe,
            double_encoded_flag=norm.double_encoded_flag,
            blocked_by_policy=blocked_by_policy,
        )
        session.add(event)
        ingested += 1

    if ingested > 0:
        await emit_dashboard_event(
            session,
            {"type": "telemetry_batch", "ingested": ingested, "probes": probes, "capped": capped},
        )
    await session.flush()
    return {"ingested": ingested, "probes": probes, "capped": capped}
