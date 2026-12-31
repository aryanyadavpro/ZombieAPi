"""Internal Kong http-log telemetry ingestion endpoint (token-authenticated)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.core.security import verify_constant_time
from app.db.session import get_db_session
from app.services.telemetry_ingest import KongLogEnvelope, ingest_kong_batch

router = APIRouter(prefix="/internal/v1/telemetry", tags=["internal-telemetry"])
_MAX_BATCH_EVENTS = 500


@router.post("/kong", status_code=status.HTTP_202_ACCEPTED)
async def receive_kong_telemetry(
    request: Request,
    x_telemetry_token: str | None = Header(default=None, alias="X-Telemetry-Token"),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> dict[str, int]:
    """Accept batched sanitized Kong http-log payloads over the internal telemetry network."""
    expected_token = settings.telemetry_ingest_token.get_secret_value()
    if not x_telemetry_token or not verify_constant_time(expected_token, x_telemetry_token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid_telemetry_token",
        )

    try:
        payload: Any = await request.json()
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="invalid_json_payload",
        ) from exc

    raw_items = payload if isinstance(payload, list) else [payload]
    if len(raw_items) > _MAX_BATCH_EVENTS:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="telemetry_batch_too_large",
        )

    envelopes: list[KongLogEnvelope] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        try:
            envelopes.append(KongLogEnvelope.model_validate(item))
        except ValidationError:
            continue

    result = await ingest_kong_batch(session, envelopes, settings)
    await session.commit()
    return result
