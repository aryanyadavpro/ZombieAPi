"""Tamper-evident append-only SHA-256 hash-chained audit logger and verifier."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.redaction import redact_data
from app.db.models.entities import AuditLog

GENESIS_HASH = "0" * 64
# Fixed transaction-scoped advisory lock key preventing hash-chain forks on concurrent writes.
_AUDIT_CHAIN_LOCK_ID = 741_852_963


@dataclass(frozen=True)
class AuditChainRow:
    """Minimal immutable representation used by pure hash-chain verification."""

    seq: int
    id: uuid.UUID
    actor_user_id: uuid.UUID | None
    actor_type: str
    action: str
    target_type: str
    target_id: str | None
    metadata: Mapping[str, Any]
    prev_hash: str
    entry_hash: str
    created_at: datetime


@dataclass(frozen=True)
class AuditVerificationResult:
    """Result returned by audit chain verification."""

    valid: bool
    checked_count: int
    last_seq: int | None
    last_hash: str | None
    broken_at_seq: int | None
    reason: str | None


def compute_audit_entry_hash(
    *,
    prev_hash: str,
    entry_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    actor_type: str,
    action: str,
    target_type: str,
    target_id: str | None,
    metadata: Mapping[str, Any],
    created_at: datetime,
) -> str:
    """Compute canonical SHA-256 entry hash linked to prev_hash."""
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "id": str(entry_id),
            "actor_user_id": str(actor_user_id) if actor_user_id else None,
            "actor_type": actor_type,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "metadata": metadata,
            "created_at": created_at.astimezone(UTC).isoformat(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_chain_rows(rows: Iterable[AuditChainRow]) -> AuditVerificationResult:
    """Verify hash linkage and entry hashes for an ordered sequence of audit rows."""
    expected_prev = GENESIS_HASH
    checked = 0
    last_seq: int | None = None
    last_hash: str | None = None

    for row in rows:
        # PostgreSQL BIGSERIAL sequences are non-transactional, so rolled-back inserts can
        # leave harmless seq gaps while the cryptographic prev_hash chain stays unbroken.
        if last_seq is not None and row.seq <= last_seq:
            return AuditVerificationResult(
                valid=False,
                checked_count=checked,
                last_seq=last_seq,
                last_hash=last_hash,
                broken_at_seq=row.seq,
                reason=f"sequence_not_monotonic_{last_seq}_to_{row.seq}",
            )
        if row.prev_hash != expected_prev:
            return AuditVerificationResult(
                valid=False,
                checked_count=checked,
                last_seq=last_seq,
                last_hash=last_hash,
                broken_at_seq=row.seq,
                reason="prev_hash_mismatch",
            )
        recomputed = compute_audit_entry_hash(
            prev_hash=row.prev_hash,
            entry_id=row.id,
            actor_user_id=row.actor_user_id,
            actor_type=row.actor_type,
            action=row.action,
            target_type=row.target_type,
            target_id=row.target_id,
            metadata=row.metadata,
            created_at=row.created_at,
        )
        if recomputed != row.entry_hash:
            return AuditVerificationResult(
                valid=False,
                checked_count=checked,
                last_seq=last_seq,
                last_hash=last_hash,
                broken_at_seq=row.seq,
                reason="entry_hash_mismatch",
            )
        expected_prev = row.entry_hash
        last_seq = row.seq
        last_hash = row.entry_hash
        checked += 1

    return AuditVerificationResult(
        valid=True,
        checked_count=checked,
        last_seq=last_seq,
        last_hash=last_hash,
        broken_at_seq=None,
        reason=None,
    )


async def append_audit_log(
    session: AsyncSession,
    *,
    action: str,
    target_type: str,
    target_id: str | None = None,
    actor_user_id: uuid.UUID | None = None,
    actor_type: str = "SYSTEM",
    actor_ip_hash: str | None = None,
    request_id: str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> AuditLog:
    """Append a redacted, hash-chained audit entry inside the active transaction."""
    await session.execute(
        text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": _AUDIT_CHAIN_LOCK_ID}
    )
    last_hash_result = await session.execute(
        select(AuditLog.entry_hash).order_by(AuditLog.seq.desc()).limit(1)
    )
    prev_hash = last_hash_result.scalar_one_or_none() or GENESIS_HASH

    entry_id = uuid.uuid4()
    created_at = datetime.now(UTC)
    redacted_meta: dict[str, Any] = dict(redact_data(dict(metadata or {})))

    entry_hash = compute_audit_entry_hash(
        prev_hash=prev_hash,
        entry_id=entry_id,
        actor_user_id=actor_user_id,
        actor_type=actor_type,
        action=action,
        target_type=target_type,
        target_id=target_id,
        metadata=redacted_meta,
        created_at=created_at,
    )

    row = AuditLog(
        id=entry_id,
        actor_user_id=actor_user_id,
        actor_type=actor_type,
        actor_ip_hash=actor_ip_hash,
        action=action,
        target_type=target_type,
        target_id=target_id,
        request_id=request_id,
        metadata_json=redacted_meta,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=created_at,
    )
    session.add(row)
    await session.flush()
    return row


async def verify_audit_chain(session: AsyncSession) -> AuditVerificationResult:
    """Stream audit_logs in ascending seq order and verify full chain integrity."""
    stmt = select(AuditLog).order_by(AuditLog.seq.asc())
    stream = await session.stream_scalars(stmt)
    rows: list[AuditChainRow] = []
    async for record in stream:
        rows.append(
            AuditChainRow(
                seq=record.seq,
                id=record.id,
                actor_user_id=record.actor_user_id,
                actor_type=record.actor_type,
                action=record.action,
                target_type=record.target_type,
                target_id=record.target_id,
                metadata=record.metadata_json,
                prev_hash=record.prev_hash,
                entry_hash=record.entry_hash,
                created_at=record.created_at,
            )
        )
    return verify_chain_rows(rows)
