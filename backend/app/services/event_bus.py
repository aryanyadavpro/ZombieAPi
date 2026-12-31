"""PostgreSQL LISTEN/NOTIFY event bus for real-time SSE dashboard streaming."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncGenerator

import asyncpg
import structlog

from app.config import Settings

logger = structlog.get_logger(__name__)
CHANNEL_NAME = "dashboard_events"


async def subscribe_dashboard_events(
    settings: Settings,
    *,
    heartbeat_seconds: float = 15.0,
) -> AsyncGenerator[str, None]:
    """Yield raw JSON event strings from Postgres NOTIFY (with keepalive heartbeats)."""
    queue: asyncio.Queue[str] = asyncio.Queue(maxsize=256)

    def _on_notify(_conn: asyncpg.Connection, _pid: int, _channel: str, payload: str) -> None:
        with contextlib.suppress(asyncio.QueueFull):
            queue.put_nowait(payload)

    dsn = (
        f"postgresql://{settings.zombieapi_app_user}:"
        f"{settings.zombieapi_app_password.get_secret_value()}"
        f"@{settings.postgres_host}:{settings.postgres_port}/{settings.zombieapi_db_name}"
    )

    conn: asyncpg.Connection | None = None
    try:
        conn = await asyncpg.connect(dsn=dsn, timeout=5.0)
        await conn.add_listener(CHANNEL_NAME, _on_notify)
        while True:
            try:
                payload = await asyncio.wait_for(queue.get(), timeout=heartbeat_seconds)
                yield payload
            except TimeoutError:
                yield ""  # Signals caller to emit SSE comment heartbeat
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.warning("sse_listener_disconnected", error=str(exc))
    finally:
        if conn is not None:
            with contextlib.suppress(Exception):
                await conn.remove_listener(CHANNEL_NAME, _on_notify)
                await conn.close()
