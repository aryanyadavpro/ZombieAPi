"""Security tests for audit hash chain integrity & tamper detection."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from app.core.audit import (
    GENESIS_HASH,
    AuditChainRow,
    compute_audit_entry_hash,
    verify_chain_rows,
)
from app.core.redaction import REDACTED_VALUE, redact_data


def _make_row(seq: int, prev_hash: str, action: str, meta: dict[str, object]) -> AuditChainRow:
    entry_id = uuid.uuid4()
    ts = datetime(2027, 1, 1, 0, seq, tzinfo=UTC)
    digest = compute_audit_entry_hash(
        prev_hash=prev_hash,
        entry_id=entry_id,
        actor_user_id=None,
        actor_type="SYSTEM",
        action=action,
        target_type="kong_policy",
        target_id="p-1",
        metadata=meta,
        created_at=ts,
    )
    return AuditChainRow(
        seq=seq,
        id=entry_id,
        actor_user_id=None,
        actor_type="SYSTEM",
        action=action,
        target_type="kong_policy",
        target_id="p-1",
        metadata=meta,
        prev_hash=prev_hash,
        entry_hash=digest,
        created_at=ts,
    )


def test_valid_chain_passes_and_tamper_fails() -> None:
    r1 = _make_row(1, GENESIS_HASH, "policy.dry_run", {"reason": "initial"})
    r2 = _make_row(2, r1.entry_hash, "policy.applied", {"reason": "approved"})
    r3 = _make_row(3, r2.entry_hash, "policy.rolled_back", {"reason": "restored"})

    ok = verify_chain_rows([r1, r2, r3])
    assert ok.valid is True
    assert ok.checked_count == 3

    # Tamper metadata on row 2
    tampered_r2 = AuditChainRow(**{**r2.__dict__, "metadata": {"reason": "forged"}})
    bad = verify_chain_rows([r1, tampered_r2, r3])
    assert bad.valid is False
    assert bad.broken_at_seq == 2
    assert bad.reason == "entry_hash_mismatch"

    # Delete row 2 (must fail cryptographically via prev_hash mismatch)
    deleted = verify_chain_rows([r1, r3])
    assert deleted.valid is False
    assert deleted.broken_at_seq == 3
    assert deleted.reason == "prev_hash_mismatch"

    # Rolled-back BIGSERIAL insert leaves a seq gap while prev_hash remains unbroken
    r_after_rollback = _make_row(4, r1.entry_hash, "service.deleted", {"name": "old"})
    gap_ok = verify_chain_rows([r1, r_after_rollback])
    assert gap_ok.valid is True
    assert gap_ok.checked_count == 2


def test_redaction_strips_secrets() -> None:
    cleaned = redact_data(
        {
            "authorization": "Bearer supersecret",
            "cookie": "session=abc",
            "nested": {"x-telemetry-token": "12345", "safe": "ok"},
        }
    )
    assert cleaned["authorization"] == REDACTED_VALUE
    assert cleaned["cookie"] == REDACTED_VALUE
    assert cleaned["nested"]["x-telemetry-token"] == REDACTED_VALUE
    assert cleaned["nested"]["safe"] == "ok"
