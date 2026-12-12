import asyncio

import httpx
import pytest

from infra_ssrf_safe_fetch import SafeFetcher, SsrfBlockedError, validate_url
from infra_ssrf_safe_fetch.cli import build_parser


def public_resolver(host):
    return {"example.com": ["93.184.216.34"], "internal.test": ["10.0.0.5"]}[host]


def test_public_url_allowed():
    result = validate_url("https://example.com/path", resolver=public_resolver)
    assert result["ips"] == ["93.184.216.34"]


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost:8080/admin",
        "http://10.0.0.5/",
        "ftp://example.com/file",
        "https://user:pass@example.com/",
        "http://[::1]/",
    ],
)
def test_blocked_urls(url):
    with pytest.raises(SsrfBlockedError):
        validate_url(url, resolver=public_resolver)


def test_private_dns_blocked():
    with pytest.raises(SsrfBlockedError):
        validate_url("https://internal.test/", resolver=public_resolver)


def test_fetch_mock_transport():
    def handler(request):
        return httpx.Response(200, text="hello")

    fetcher = SafeFetcher(
        resolver=lambda h: ["93.184.216.34"], transport=httpx.MockTransport(handler)
    )
    result = asyncio.run(fetcher.fetch("https://example.com/data"))
    assert result.status_code == 200
    assert result.text() == "hello"


def test_redirect_to_private_blocked():
    def handler(request):
        return httpx.Response(302, headers={"location": "http://169.254.169.254/"})

    fetcher = SafeFetcher(
        resolver=lambda h: ["93.184.216.34"], transport=httpx.MockTransport(handler)
    )
    with pytest.raises(SsrfBlockedError):
        asyncio.run(fetcher.fetch("https://example.com/start"))


def test_cli_parser():
    args = build_parser().parse_args(["https://example.com"])
    assert args.method == "GET"
