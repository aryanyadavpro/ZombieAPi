"""Safe localhost traffic simulator generating baseline, zombie, shadow, and probe hits."""

from __future__ import annotations

import os
import random
import time

import httpx

TARGET = os.getenv("TARGET_GATEWAY_URL", "http://kong:8000").rstrip("/")
INTERVAL = float(os.getenv("REQUEST_INTERVAL_SECONDS", "2.0"))

# Strictly fake synthetic demo scenarios
SCENARIOS: list[tuple[str, str, dict[str, str]]] = [
    ("GET", "/api/v2/health", {}),
    ("GET", "/api/v2/orders?page=1&limit=10", {"Authorization": "Bearer demo-synthetic-token"}),
    ("GET", "/api/v2/orders/42", {"Authorization": "Bearer demo-synthetic-token"}),
    ("GET", "/api/v1/orders/42", {}),  # Zombie + unauthenticated 2xx!
    ("GET", "/api/v1/orders/99", {}),  # Zombie + ID collapse!
    ("POST", "/api/v1/legacy-auth", {}),  # Zombie legacy auth!
    ("GET", "/api/internal/export-users?dump=all", {}),  # Shadow + query key drift!
    ("GET", "/api/v1/debug/env-summary", {}),  # Shadow debug endpoint!
    ("POST", "/api/v2/admin/bulk-reset", {}),  # Shadow sensitive admin endpoint!
    ("GET", "/.env", {}),  # Bot probe noise (filtered!)
    ("GET", "/wp-login.php", {}),  # Bot probe noise (filtered!)
]


def main() -> None:
    rng = random.SystemRandom()
    with httpx.Client(base_url=TARGET, timeout=5.0) as client:
        while True:
            method, path, headers = rng.choice(SCENARIOS)
            try:
                resp = client.request(method, path, headers=headers)
                print(f"{method} {path} -> {resp.status_code}", flush=True)
            except httpx.HTTPError as exc:
                print(f"Traffic error: {exc}", flush=True)
            time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
