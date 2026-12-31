"""SSRF-safe outbound HTTP fetcher for remote OpenAPI specification imports.

Protections enforced:
- HTTPS-only unless APP_ENV=development AND ALLOW_PRIVATE_OPENAPI_URLS=true.
- Rejects URL credentials and blocked internal service hostnames.
- Resolves DNS and blocks loopback, RFC1918, link-local/metadata (169.254.169.254),
  CGNAT (100.64.0.0/10), multicast, reserved, unspecified, and IPv6 ULA ranges.
- Disables automatic redirects and re-validates every redirect hop (max 3 hops).
- Streams response body with a strict max-byte limit and short timeouts.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import httpx

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "kong",
        "postgres",
        "inspection-engine",
        "worker",
        "dashboard",
        "demo-upstream",
        "metadata.google.internal",
        "metadata",
    }
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_MAX_REDIRECTS = 3


class SSRFBlockedError(ValueError):
    """Raised when a remote URL violates outbound fetch safety rules."""


def is_blocked_ip(ip_text: str) -> bool:
    """Return True if an IP literal falls into any non-public / restricted range."""
    addr = ipaddress.ip_address(ip_text)
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return True
    return isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK


def _resolve_host_ips(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos if info[4]})


async def validate_outbound_url(url: str, *, allow_private: bool = False) -> str:
    """Validate URL scheme, hostname, and resolved IP addresses."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in ({"http", "https"} if allow_private else {"https"}):
        raise SSRFBlockedError("Only HTTPS OpenAPI URLs are permitted.")
    if not parsed.hostname:
        raise SSRFBlockedError("URL must include a valid hostname.")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("URLs containing embedded credentials are forbidden.")

    hostname = parsed.hostname.lower().rstrip(".")
    if not allow_private:
        if hostname in _BLOCKED_HOSTNAMES or hostname.endswith((".local", ".internal")):
            raise SSRFBlockedError(f"Hostname '{hostname}' is blocked by SSRF policy.")

        # Reject direct IP literals immediately before DNS resolution.
        try:
            if is_blocked_ip(hostname):
                raise SSRFBlockedError(f"IP address '{hostname}' is blocked by SSRF policy.")
        except ValueError:
            pass

        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            ips = await asyncio.to_thread(_resolve_host_ips, hostname, port)
        except OSError as exc:
            raise SSRFBlockedError("Failed to resolve remote hostname.") from exc

        if not ips:
            raise SSRFBlockedError("Remote hostname resolved to no IP addresses.")
        for ip in ips:
            if is_blocked_ip(ip):
                raise SSRFBlockedError(
                    f"Hostname '{hostname}' resolves to blocked IP range ({ip})."
                )

    return url.strip()


async def fetch_openapi_url(
    url: str,
    *,
    allow_private: bool = False,
    max_bytes: int = 5_242_880,
    timeout_seconds: float = 10.0,
) -> tuple[bytes, str]:
    """Fetch remote OpenAPI content safely with redirect re-validation and byte cap."""
    current_url = await validate_outbound_url(url, allow_private=allow_private)
    timeout = httpx.Timeout(connect=5.0, read=timeout_seconds, write=5.0, pool=5.0)

    async with httpx.AsyncClient(follow_redirects=False, timeout=timeout, verify=True) as client:
        for _ in range(_MAX_REDIRECTS + 1):
            async with client.stream("GET", current_url) as response:
                if response.status_code in {301, 302, 303, 307, 308}:
                    location = response.headers.get("location")
                    if not location:
                        raise SSRFBlockedError("Redirect response missing Location header.")
                    next_url = urljoin(current_url, location)
                    current_url = await validate_outbound_url(next_url, allow_private=allow_private)
                    continue

                response.raise_for_status()
                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_bytes(chunk_size=65_536):
                    total += len(chunk)
                    if total > max_bytes:
                        raise SSRFBlockedError("Remote OpenAPI spec exceeds maximum allowed size.")
                    chunks.append(chunk)
                content_type = response.headers.get("content-type", "")
                return b"".join(chunks), content_type

    raise SSRFBlockedError("Too many redirects while fetching OpenAPI URL.")
