"""Bounded in-memory async-safe sliding-window rate limiter.

For single-instance deployments this enforces login and sensitive-route throttling
without introducing Redis. In multi-replica production deployments, enforce global
quotas at Kong Gateway or a shared store.
"""

from __future__ import annotations

import asyncio
import time
from collections import deque


class SlidingWindowRateLimiter:
    """Thread/async-safe per-key sliding-window limiter with bounded memory."""

    def __init__(self, *, max_requests: int, window_seconds: int, max_keys: int = 10_000) -> None:
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._max_keys = max_keys
        self._hits: dict[str, deque[float]] = {}
        self._lock = asyncio.Lock()

    async def allow(self, key: str) -> tuple[bool, int]:
        """Return (is_allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - self._window_seconds
        async with self._lock:
            if len(self._hits) >= self._max_keys and key not in self._hits:
                self._evict_stale(cutoff)
                if len(self._hits) >= self._max_keys:
                    oldest_key = next(iter(self._hits))
                    del self._hits[oldest_key]

            bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self._max_requests:
                retry_after = max(1, int(self._window_seconds - (now - bucket[0])))
                return False, retry_after

            bucket.append(now)
            return True, 0

    def _evict_stale(self, cutoff: float) -> None:
        stale_keys = [k for k, q in self._hits.items() if not q or q[-1] <= cutoff]
        for k in stale_keys:
            del self._hits[k]
