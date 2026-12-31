"""CLI tool to cryptographically verify the tamper-evident audit_logs SHA-256 chain."""

from __future__ import annotations

import asyncio
import json
import sys

from app.core.audit import verify_audit_chain
from app.db.session import dispose_engine, get_session_factory


async def main() -> int:
    factory = get_session_factory()
    async with factory() as session:
        result = await verify_audit_chain(session)
    await dispose_engine()

    print(
        json.dumps(
            {
                "valid": result.valid,
                "checked_count": result.checked_count,
                "last_seq": result.last_seq,
                "last_hash": result.last_hash,
                "broken_at_seq": result.broken_at_seq,
                "reason": result.reason,
            },
            indent=2,
        )
    )
    return 0 if result.valid else 2


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
