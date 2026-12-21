"""Outbound HTTP guard against SSRF and DNS rebinding."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse, urlunparse

import httpx

_BLOCKED_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),  # RFC 6598 CGNAT
    ipaddress.ip_network("198.18.0.0/15"),  # Benchmarking
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local / cloud metadata
    ipaddress.ip_network("64:ff9b::/96"),  # NAT64 well-known prefix
    ipaddress.ip_network("64:ff9b:1::/48"),  # NAT64 local-use prefix
    ipaddress.ip_network("fec0::/10"),  # Deprecated IPv6 site-local
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
)
_BLOCKED_HOSTS = frozenset({"localhost", "metadata.google.internal", "metadata.goog"})
_SENSITIVE_REDIRECT_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie"})


class SsrfBlockedError(ValueError):
    pass


def _ip_blocked(value):
    raw = str(value).strip().split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and _ip_blocked(str(ip.ipv4_mapped)):
            return True
        if ip.sixtofour is not None and _ip_blocked(str(ip.sixtofour)):
            return True
        if ip.teredo is not None and any(_ip_blocked(str(part)) for part in ip.teredo):
            return True
        if ip.is_site_local:
            return True
    if not ip.is_global:
        return True
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    return any(ip in net for net in _BLOCKED_NETWORKS)


def default_resolver(hostname):
    return [info[4][0] for info in socket.getaddrinfo(hostname, None)]


def _origin(parsed):
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").rstrip(".").lower()
    default_port = 443 if scheme == "https" else 80
    return (scheme, host, parsed.port or default_port)


def validate_url(url, resolver=default_resolver, allow_http=True):
    raw_url = str(url)
    if any(ch in raw_url for ch in ("\r", "\n", "\x00")):
        raise SsrfBlockedError("control characters are not allowed in URL")
    parsed = urlparse(raw_url)
    scheme = parsed.scheme.lower()
    if scheme not in ({"http", "https"} if allow_http else {"https"}):
        raise SsrfBlockedError(f"scheme not allowed: {parsed.scheme}")
    if parsed.username or parsed.password:
        raise SsrfBlockedError("URLs with embedded credentials are not allowed")
    host = parsed.hostname
    if not host:
        raise SsrfBlockedError("URL must include a host")
    normalized_host = host.rstrip(".").lower()
    if (
        not normalized_host
        or normalized_host in _BLOCKED_HOSTS
        or normalized_host.endswith(".localhost")
    ):
        raise SsrfBlockedError("local/metadata hosts are not allowed")
    try:
        ips = [str(ipaddress.ip_address(normalized_host.split("%", 1)[0]))]
    except ValueError:
        try:
            ips = list(resolver(normalized_host))
        except OSError as exc:
            raise SsrfBlockedError(f"host resolution failed: {normalized_host}") from exc
    if not ips:
        raise SsrfBlockedError("host did not resolve")
    for ip in ips:
        if _ip_blocked(ip):
            raise SsrfBlockedError(f"blocked destination address: {ip}")
    return {"url": parsed.geturl(), "host": normalized_host, "ips": ips, "scheme": scheme}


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
        info = validate_url(current, resolver=self.resolver)
        req_method = str(method).upper()
        req_headers = dict(headers or {})
        req_body = body
        async with httpx.AsyncClient(
            transport=self.transport, timeout=self.timeout, follow_redirects=False
        ) as client:
            for _ in range(self.max_redirects + 1):
                parsed = urlparse(current)
                target_url = current
                hop_headers = dict(req_headers)
                extensions = None
                if self.transport is None:
                    pinned_ip = info["ips"][0].split("%", 1)[0]
                    ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
                    netloc = f"{ip_host}:{parsed.port}" if parsed.port else ip_host
                    target_url = urlunparse(parsed._replace(netloc=netloc))
                    hop_headers = {k: v for k, v in hop_headers.items() if k.lower() != "host"}
                    hop_headers["Host"] = parsed.netloc
                    if info["scheme"] == "https":
                        extensions = {"sni_hostname": info["host"].encode("idna")}
                response = await client.request(
                    req_method,
                    target_url,
                    headers=hop_headers,
                    content=req_body,
                    extensions=extensions,
                )
                if response.status_code not in {301, 302, 303, 307, 308}:
                    return SafeFetchResult(
                        url, current, response.status_code, dict(response.headers), response.content
                    )
                location = response.headers.get("location")
                if not location:
                    return SafeFetchResult(
                        url, current, response.status_code, dict(response.headers), response.content
                    )
                next_url = urljoin(current, location)
                next_info = validate_url(next_url, resolver=self.resolver)
                if _origin(parsed) != _origin(urlparse(next_url)):
                    req_headers = {
                        k: v
                        for k, v in req_headers.items()
                        if k.lower() not in _SENSITIVE_REDIRECT_HEADERS
                    }
                if response.status_code == 303 or (
                    response.status_code in {301, 302} and req_method == "POST"
                ):
                    req_method = "GET"
                    req_body = None
                current = next_url
                info = next_info
        raise SsrfBlockedError("too many redirects")

    def fetch_sync(self, url, **kwargs):
        return asyncio.run(self.fetch(url, **kwargs))
