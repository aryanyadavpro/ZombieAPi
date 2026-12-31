"""Security tests for SSRF protection on remote OpenAPI URL imports."""

from __future__ import annotations

import pytest

from app.core.ssrf import SSRFBlockedError, is_blocked_ip, validate_outbound_url


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/openapi.json",
        "http://127.0.0.1/openapi.yaml",
        "https://127.0.0.1/openapi.yaml",
        "http://kong:8001/plugins",
        "https://kong:8001/services",
        "https://postgres:5432/db",
        "https://localhost/spec.yaml",
        "https://10.0.0.5/spec.yaml",
        "https://192.168.1.10/spec.yaml",
        "https://user:pass@example.com/spec.yaml",
    ],
)
async def test_ssrf_blocks_dangerous_urls(blocked_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        await validate_outbound_url(blocked_url, allow_private=False)


def test_blocked_ip_ranges() -> None:
    for ip in (
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fc00::1",
    ):
        assert is_blocked_ip(ip) is True
    assert is_blocked_ip("93.184.216.34") is False
