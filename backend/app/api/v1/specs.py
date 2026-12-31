"""OpenAPI spec registry, SSRF-guarded URL import, and HMAC-signed CI/CD webhooks."""

from __future__ import annotations

import re
import time
import uuid
from datetime import UTC, datetime

import httpx
from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    Header,
    HTTPException,
    Request,
    UploadFile,
    status,
)
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import (
    ProbePathResult,
    ServiceCreateRequest,
    ServiceProbeRequest,
    ServicePublic,
    SpecDetailResponse,
    SpecImportUrlRequest,
    SpecOperationPublic,
    SpecSummary,
    WebhookClientPublic,
    WebhookCreatedResponse,
    WebhookCreateRequest,
)
from app.config import Settings, get_settings
from app.core.audit import append_audit_log
from app.core.security import (
    decrypt_secret,
    encrypt_secret,
    generate_opaque_token,
    require_roles,
    verify_webhook_signature,
)
from app.core.ssrf import SSRFBlockedError, fetch_openapi_url, validate_outbound_url
from app.db.models.entities import (
    ApiService,
    OpenApiSpec,
    SpecOperation,
    User,
    WebhookClient,
)
from app.db.models.enums import UserRole
from app.db.session import get_db_session
from app.services.kong_client import KongAdminClient, KongClientError
from app.services.spec_importer import SpecValidationError, parse_openapi_bytes

router = APIRouter(prefix="/api/v1", tags=["specs"])
_SAFE_PROBE_PATH_RE = re.compile(r"^/[A-Za-z0-9/_\-.~]*$")


async def _persist_parsed_spec(
    session: AsyncSession,
    *,
    service_id: uuid.UUID,
    raw_bytes: bytes,
    filename: str,
    max_bytes: int,
    actor_user_id: uuid.UUID | None,
    actor_type: str,
    request_id: str | None,
) -> OpenApiSpec:
    parsed = parse_openapi_bytes(raw_bytes, filename=filename, max_bytes=max_bytes)
    dup_res = await session.execute(
        select(OpenApiSpec).where(
            OpenApiSpec.service_id == service_id,
            OpenApiSpec.spec_sha256 == parsed.spec_sha256,
        )
    )
    existing = dup_res.scalar_one_or_none()
    if existing is not None:
        return existing

    spec = OpenApiSpec(
        service_id=service_id,
        version=parsed.version,
        title=parsed.title,
        spec_format=parsed.spec_format,
        spec_sha256=parsed.spec_sha256,
        raw_spec=parsed.raw_spec,
        default_sunset_at=parsed.default_sunset_at,
        uploaded_by=actor_user_id,
        is_active=True,
    )
    session.add(spec)
    await session.flush()

    for op in parsed.operations:
        session.add(
            SpecOperation(
                spec_id=spec.id,
                service_id=service_id,
                method=op.method,
                path_template=op.path_template,
                operation_id=op.operation_id,
                is_deprecated=op.is_deprecated,
                sunset_at=op.sunset_at,
                requires_auth=op.requires_auth,
                is_public=op.is_public,
                allowed_query_params=list(op.allowed_query_params),
                expected_statuses=list(op.expected_statuses),
                tags=list(op.tags),
            )
        )

    await append_audit_log(
        session,
        action="spec.uploaded",
        target_type="openapi_spec",
        target_id=str(spec.id),
        actor_user_id=actor_user_id,
        actor_type=actor_type,
        request_id=request_id,
        metadata={
            "title": spec.title,
            "version": spec.version,
            "operations_count": len(parsed.operations),
            "sha256": spec.spec_sha256[:16],
        },
    )
    return spec


@router.get("/services", response_model=list[ServicePublic])
async def list_services(
    _user: User = Depends(
        require_roles(
            UserRole.VIEWER, UserRole.DEVELOPER, UserRole.SECURITY_ANALYST, UserRole.ADMIN
        )
    ),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> list[ServicePublic]:
    kong = KongAdminClient(
        base_url=settings.kong_admin_url, tls_verify=settings.kong_admin_tls_verify
    )
    active_kong_name: str | None = None
    try:
        active_kong_name = await kong.get_catchall_service_name()
    except KongClientError:
        active_kong_name = None

    res = await session.execute(select(ApiService).order_by(ApiService.name.asc()))
    items: list[ServicePublic] = []
    for svc in res.scalars().all():
        pub = ServicePublic.model_validate(svc)
        pub.is_kong_active = svc.name == active_kong_name
        items.append(pub)
    return items


@router.post("/services", response_model=ServicePublic, status_code=status.HTTP_201_CREATED)
async def create_or_connect_service(
    body: ServiceCreateRequest,
    request: Request,
    user: User = Depends(require_roles(UserRole.SECURITY_ANALYST, UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> ServicePublic:
    """Safely register a website/API upstream (SSRF-guarded) and wire it into Kong."""
    upstream_url = body.upstream_url.rstrip("/")
    try:
        await validate_outbound_url(
            upstream_url,
            allow_private=settings.allow_private_openapi_urls and settings.app_env == "development",
        )
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    kong = KongAdminClient(
        base_url=settings.kong_admin_url, tls_verify=settings.kong_admin_tls_verify
    )
    try:
        kong_service_id = await kong.upsert_service(
            service_name=body.name, upstream_url=upstream_url
        )
        if body.activate:
            await kong.point_catchall_to_service(service_name=body.name)
    except KongClientError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY, detail="kong_service_sync_failed"
        ) from exc

    existing_res = await session.execute(select(ApiService).where(ApiService.name == body.name))
    service = existing_res.scalar_one_or_none()
    if service is None:
        service = ApiService(
            name=body.name,
            host=upstream_url,
            kong_service_id=kong_service_id,
            environment=body.environment,
            owner_team=body.owner_team,
            is_active=True,
        )
        session.add(service)
    else:
        service.host = upstream_url
        service.kong_service_id = kong_service_id
        service.environment = body.environment
        service.owner_team = body.owner_team
        service.is_active = True
    await session.flush()

    await append_audit_log(
        session,
        action="service.connected",
        target_type="api_service",
        target_id=str(service.id),
        actor_user_id=user.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
        metadata={"name": service.name, "host": upstream_url, "activated": body.activate},
    )
    await session.commit()
    pub = ServicePublic.model_validate(service)
    pub.is_kong_active = body.activate
    return pub


@router.post("/services/{service_id}/activate", response_model=ServicePublic)
async def activate_service_in_kong(
    service_id: uuid.UUID,
    request: Request,
    user: User = Depends(require_roles(UserRole.SECURITY_ANALYST, UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> ServicePublic:
    """Switch Kong's discovery catch-all route to target this service."""
    service = await session.get(ApiService, service_id)
    if service is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="service_not_found")

    kong = KongAdminClient(
        base_url=settings.kong_admin_url, tls_verify=settings.kong_admin_tls_verify
    )
    try:
        kong_service_id = await kong.upsert_service(
            service_name=service.name, upstream_url=service.host
        )
        await kong.point_catchall_to_service(service_name=service.name)
    except KongClientError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY, detail="kong_activate_failed"
        ) from exc

    service.kong_service_id = kong_service_id
    await append_audit_log(
        session,
        action="service.activated",
        target_type="api_service",
        target_id=str(service.id),
        actor_user_id=user.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
        metadata={"name": service.name},
    )
    await session.commit()
    pub = ServicePublic.model_validate(service)
    pub.is_kong_active = True
    return pub


@router.post("/services/{service_id}/probe", response_model=list[ProbePathResult])
async def run_safe_service_probe(
    service_id: uuid.UUID,
    body: ServiceProbeRequest,
    request: Request,
    user: User = Depends(require_roles(UserRole.SECURITY_ANALYST, UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> list[ProbePathResult]:
    """Run bounded read-only GET checks through Kong proxy for the active service."""
    service = await session.get(ApiService, service_id)
    if service is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="service_not_found")

    cleaned_paths: list[str] = []
    for raw in body.paths:
        p = raw.strip()
        if not p.startswith("/") or ".." in p or not _SAFE_PROBE_PATH_RE.match(p):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="invalid_probe_path",
            )
        cleaned_paths.append(p)

    kong = KongAdminClient(
        base_url=settings.kong_admin_url, tls_verify=settings.kong_admin_tls_verify
    )
    active_name = await kong.get_catchall_service_name()
    if active_name != service.name:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="activate_service_in_kong_before_probing",
        )

    results: list[ProbePathResult] = []
    timeout = httpx.Timeout(connect=3.0, read=5.0, write=3.0, pool=3.0)
    async with httpx.AsyncClient(
        base_url=settings.kong_proxy_url.rstrip("/"), timeout=timeout, follow_redirects=False
    ) as client:
        for path in cleaned_paths:
            started = time.monotonic()
            try:
                resp = await client.get(path)
                latency_ms = int((time.monotonic() - started) * 1000)
                results.append(
                    ProbePathResult(path=path, status_code=resp.status_code, latency_ms=latency_ms)
                )
            except httpx.HTTPError:
                latency_ms = int((time.monotonic() - started) * 1000)
                results.append(
                    ProbePathResult(
                        path=path,
                        status_code=0,
                        latency_ms=latency_ms,
                        error="request_failed",
                    )
                )

    await append_audit_log(
        session,
        action="service.safe_probe",
        target_type="api_service",
        target_id=str(service.id),
        actor_user_id=user.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
        metadata={"name": service.name, "paths_count": len(cleaned_paths)},
    )
    await session.commit()
    return results


@router.get("/specs", response_model=list[SpecSummary])
async def list_specs(
    _user: User = Depends(
        require_roles(
            UserRole.VIEWER, UserRole.DEVELOPER, UserRole.SECURITY_ANALYST, UserRole.ADMIN
        )
    ),
    session: AsyncSession = Depends(get_db_session),
) -> list[SpecSummary]:
    res = await session.execute(select(OpenApiSpec).order_by(desc(OpenApiSpec.created_at)))
    return [SpecSummary.model_validate(s) for s in res.scalars().all()]


@router.get("/specs/{spec_id}", response_model=SpecDetailResponse)
async def get_spec_detail(
    spec_id: uuid.UUID,
    _user: User = Depends(
        require_roles(
            UserRole.VIEWER, UserRole.DEVELOPER, UserRole.SECURITY_ANALYST, UserRole.ADMIN
        )
    ),
    session: AsyncSession = Depends(get_db_session),
) -> SpecDetailResponse:
    spec = await session.get(OpenApiSpec, spec_id)
    if spec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="spec_not_found")
    ops_res = await session.execute(
        select(SpecOperation)
        .where(SpecOperation.spec_id == spec_id)
        .order_by(SpecOperation.path_template.asc(), SpecOperation.method.asc())
    )
    return SpecDetailResponse(
        spec=SpecSummary.model_validate(spec),
        operations=[SpecOperationPublic.model_validate(op) for op in ops_res.scalars().all()],
    )


@router.delete("/specs/{spec_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_spec(
    spec_id: uuid.UUID,
    request: Request,
    user: User = Depends(require_roles(UserRole.SECURITY_ANALYST, UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> None:
    spec = await session.get(OpenApiSpec, spec_id)
    if spec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="spec_not_found")
    await append_audit_log(
        session,
        action="spec.deleted",
        target_type="openapi_spec",
        target_id=str(spec.id),
        actor_user_id=user.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
        metadata={"title": spec.title, "version": spec.version, "sha256": spec.spec_sha256[:16]},
    )
    await session.delete(spec)
    await session.commit()


@router.post("/specs/upload", response_model=SpecSummary, status_code=status.HTTP_201_CREATED)
async def upload_spec(
    request: Request,
    service_id: uuid.UUID = Form(...),
    file: UploadFile = File(...),
    user: User = Depends(
        require_roles(UserRole.DEVELOPER, UserRole.SECURITY_ANALYST, UserRole.ADMIN)
    ),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> SpecSummary:
    service = await session.get(ApiService, service_id)
    if service is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="service_not_found")
    if (
        user.role == UserRole.DEVELOPER
        and user.owner_team
        and service.owner_team
        and user.owner_team != service.owner_team
    ):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="service_team_mismatch")

    raw_bytes = await file.read(settings.max_openapi_bytes + 1)
    try:
        spec = await _persist_parsed_spec(
            session,
            service_id=service_id,
            raw_bytes=raw_bytes,
            filename=file.filename or "spec.yaml",
            max_bytes=settings.max_openapi_bytes,
            actor_user_id=user.id,
            actor_type="USER",
            request_id=getattr(request.state, "request_id", None),
        )
    except SpecValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc

    await session.commit()
    return SpecSummary.model_validate(spec)


@router.post("/specs/import-url", response_model=SpecSummary, status_code=status.HTTP_201_CREATED)
async def import_spec_from_url(
    body: SpecImportUrlRequest,
    request: Request,
    user: User = Depends(require_roles(UserRole.SECURITY_ANALYST, UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> SpecSummary:
    service = await session.get(ApiService, body.service_id)
    if service is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="service_not_found")

    try:
        raw_bytes, content_type = await fetch_openapi_url(
            body.url,
            allow_private=settings.allow_private_openapi_urls and settings.app_env == "development",
            max_bytes=settings.max_openapi_bytes,
        )
        filename = "spec.json" if "json" in content_type.lower() else "spec.yaml"
        spec = await _persist_parsed_spec(
            session,
            service_id=body.service_id,
            raw_bytes=raw_bytes,
            filename=filename,
            max_bytes=settings.max_openapi_bytes,
            actor_user_id=user.id,
            actor_type="USER",
            request_id=getattr(request.state, "request_id", None),
        )
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except SpecValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc

    await session.commit()
    return SpecSummary.model_validate(spec)


@router.post(
    "/webhooks/clients", response_model=WebhookCreatedResponse, status_code=status.HTTP_201_CREATED
)
async def create_webhook_client(
    body: WebhookCreateRequest,
    request: Request,
    user: User = Depends(require_roles(UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> WebhookCreatedResponse:
    service = await session.get(ApiService, body.service_id)
    if service is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="service_not_found")

    raw_secret = generate_opaque_token(32)
    ciphertext = encrypt_secret(raw_secret, settings.webhook_encryption_key.get_secret_value())
    client = WebhookClient(
        name=body.name,
        service_id=body.service_id,
        secret_prefix=raw_secret[:8],
        secret_ciphertext=ciphertext,
        scopes=["specs:write"],
        is_active=True,
    )
    session.add(client)
    await session.flush()
    await append_audit_log(
        session,
        action="webhook.created",
        target_type="webhook_client",
        target_id=str(client.id),
        actor_user_id=user.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
        metadata={"name": client.name, "secret_prefix": client.secret_prefix},
    )
    await session.commit()
    return WebhookCreatedResponse(
        id=client.id,
        name=client.name,
        service_id=client.service_id,
        secret_prefix=client.secret_prefix,
        webhook_secret=raw_secret,
    )


@router.get("/webhooks/clients", response_model=list[WebhookClientPublic])
async def list_webhook_clients(
    _user: User = Depends(require_roles(UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> list[WebhookClientPublic]:
    res = await session.execute(select(WebhookClient).order_by(desc(WebhookClient.created_at)))
    return [WebhookClientPublic.model_validate(c) for c in res.scalars().all()]


@router.post("/webhooks/clients/{client_id}/rotate", response_model=WebhookCreatedResponse)
async def rotate_webhook_secret(
    client_id: uuid.UUID,
    request: Request,
    user: User = Depends(require_roles(UserRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> WebhookCreatedResponse:
    client = await session.get(WebhookClient, client_id)
    if client is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="webhook_not_found")
    raw_secret = generate_opaque_token(32)
    client.secret_prefix = raw_secret[:8]
    client.secret_ciphertext = encrypt_secret(
        raw_secret, settings.webhook_encryption_key.get_secret_value()
    )
    await append_audit_log(
        session,
        action="webhook.secret_rotated",
        target_type="webhook_client",
        target_id=str(client.id),
        actor_user_id=user.id,
        actor_type="USER",
        request_id=getattr(request.state, "request_id", None),
        metadata={"name": client.name, "secret_prefix": client.secret_prefix},
    )
    await session.commit()
    return WebhookCreatedResponse(
        id=client.id,
        name=client.name,
        service_id=client.service_id,
        secret_prefix=client.secret_prefix,
        webhook_secret=raw_secret,
    )


@router.post("/webhooks/specs/{client_id}", response_model=SpecSummary)
async def webhook_upload_spec(
    client_id: uuid.UUID,
    request: Request,
    x_timestamp: str | None = Header(default=None, alias="X-Timestamp"),
    x_signature_256: str | None = Header(default=None, alias="X-Signature-256"),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> SpecSummary:
    if not x_timestamp or not x_signature_256:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="missing_signature")

    client = await session.get(WebhookClient, client_id)
    if client is None or not client.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_webhook_client"
        )

    raw_body = await request.body()
    secret = decrypt_secret(
        client.secret_ciphertext, settings.webhook_encryption_key.get_secret_value()
    )
    if not verify_webhook_signature(
        secret=secret,
        timestamp_header=x_timestamp,
        signature_header=x_signature_256,
        raw_body=raw_body,
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid_signature")

    client.last_used_at = datetime.now(UTC)
    try:
        spec = await _persist_parsed_spec(
            session,
            service_id=client.service_id,
            raw_bytes=raw_body,
            filename="webhook-spec.yaml",
            max_bytes=settings.max_openapi_bytes,
            actor_user_id=None,
            actor_type="WEBHOOK",
            request_id=getattr(request.state, "request_id", None),
        )
    except SpecValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc

    await session.commit()
    return SpecSummary.model_validate(spec)
