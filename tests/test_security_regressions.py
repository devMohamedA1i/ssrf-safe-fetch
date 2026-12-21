import asyncio

import httpx
import pytest

from infra_ssrf_safe_fetch.core import SafeFetcher, SsrfBlockedError, validate_url


@pytest.mark.parametrize(
    "bad_ip",
    [
        "100.64.0.1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:100.64.0.1",
        "fec0::1",
        "64:ff9b::127.0.0.1",
        "2002:7f00:0001::1",
    ],
)
def test_blocks_cgnat_mapped_and_special_ips(bad_ip):
    with pytest.raises(SsrfBlockedError):
        validate_url("https://example.com", resolver=lambda _: [bad_ip])


def test_blocks_trailing_dot_and_subdomain_localhost():
    with pytest.raises(SsrfBlockedError):
        validate_url("https://localhost./secret", resolver=lambda _: ["93.184.216.34"])
    with pytest.raises(SsrfBlockedError):
        validate_url("https://api.localhost/secret", resolver=lambda _: ["93.184.216.34"])


def test_strips_authorization_on_cross_origin_redirect():
    seen_headers = []

    def handler(request):
        seen_headers.append(dict(request.headers))
        if request.url.host == "a.example":
            return httpx.Response(302, headers={"Location": "https://b.example/final"})
        return httpx.Response(200, text="ok")

    fetcher = SafeFetcher(
        resolver=lambda _: ["93.184.216.34"],
        transport=httpx.MockTransport(handler),
    )
    res = asyncio.run(
        fetcher.fetch("https://a.example/start", headers={"Authorization": "Bearer topsecret"})
    )
    assert res.status_code == 200
    assert "authorization" in seen_headers[0]
    assert "authorization" not in seen_headers[1]
