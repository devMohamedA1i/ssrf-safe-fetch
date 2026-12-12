"""Outbound HTTP guard against SSRF and DNS rebinding."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx


class SsrfBlockedError(ValueError):
    pass


def _ip_blocked(value):
    ip = ipaddress.ip_address(value)
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or str(ip) == "169.254.169.254"
        or str(ip) == "fd00:ec2::254"
    )


def default_resolver(hostname):
    return [info[4][0] for info in socket.getaddrinfo(hostname, None)]


def validate_url(url, resolver=default_resolver, allow_http=True):
    parsed = urlparse(str(url))
    if parsed.scheme not in ({"http", "https"} if allow_http else {"https"}):
        raise SsrfBlockedError(f"scheme not allowed: {parsed.scheme}")
    if parsed.username or parsed.password:
        raise SsrfBlockedError("URLs with embedded credentials are not allowed")
    host = parsed.hostname
    if not host:
        raise SsrfBlockedError("URL must include a host")
    if host.lower() in {"localhost", "metadata.google.internal"}:
        raise SsrfBlockedError("local/metadata hosts are not allowed")
    try:
        ips = [str(ipaddress.ip_address(host))]
    except ValueError:
        ips = list(resolver(host))
    if not ips:
        raise SsrfBlockedError("host did not resolve")
    for ip in ips:
        if _ip_blocked(ip):
            raise SsrfBlockedError(f"blocked destination address: {ip}")
    return {"url": parsed.geturl(), "host": host, "ips": ips, "scheme": parsed.scheme}


@dataclass(frozen=True, slots=True)
class SafeFetchResult:
    requested_url: str
    final_url: str
    status_code: int
    headers: dict
    body: bytes

    def text(self, limit=10000):
        return self.body[:limit].decode("utf-8", errors="replace")


class SafeFetcher:
    def __init__(self, resolver=default_resolver, transport=None, timeout=10.0, max_redirects=5):
        self.resolver = resolver
        self.transport = transport
        self.timeout = timeout
        self.max_redirects = int(max_redirects)

    async def fetch(self, url, method="GET", headers=None, body=None):
        current = str(url)
        validate_url(current, resolver=self.resolver)
        async with httpx.AsyncClient(
            transport=self.transport, timeout=self.timeout, follow_redirects=False
        ) as client:
            for _ in range(self.max_redirects + 1):
                response = await client.request(method, current, headers=headers, content=body)
                if response.status_code not in {301, 302, 303, 307, 308}:
                    return SafeFetchResult(
                        url, current, response.status_code, dict(response.headers), response.content
                    )
                location = response.headers.get("location")
                if not location:
                    return SafeFetchResult(
                        url, current, response.status_code, dict(response.headers), response.content
                    )
                from urllib.parse import urljoin

                current = urljoin(current, location)
                validate_url(current, resolver=self.resolver)
        raise SsrfBlockedError("too many redirects")

    def fetch_sync(self, url, **kwargs):
        return asyncio.run(self.fetch(url, **kwargs))
