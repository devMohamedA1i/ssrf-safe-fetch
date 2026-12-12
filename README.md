# infra-ssrf-safe-fetch

Outbound HTTP guard blocking private IPv4/IPv6 ranges, DNS-rebinding destinations, embedded credentials, and cloud metadata addresses.

Built in Python for DevOps, application security, and backend infrastructure—container-ready, auditable, and tested offline.

## Problem

User-supplied URLs are an SSRF surface: internal services and cloud metadata endpoints are reachable from server networks. This guard validates schemes, credentials, hosts, every resolved IP, and every redirect before returning content.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Fetch a public URL:

```bash
infra-ssrf-safe-fetch https://example.com --json
```

3. Try a blocked metadata target:

```bash
infra-ssrf-safe-fetch http://169.254.169.254/latest/meta-data/; echo exit:$?
```

## Architecture

`validate_url` rejects non-HTTP schemes, embedded credentials, localhost/metadata hostnames, and any resolved IP that is private, loopback, link-local, multicast, reserved, unspecified, or the cloud metadata address. `SafeFetcher` validates each redirect hop manually.

## Usage

```python
import asyncio
from infra_ssrf_safe_fetch import SafeFetcher

result = asyncio.run(SafeFetcher().fetch("https://example.com/data"))
print(result.status_code, result.text())
```

CLI flags: positional `url`, `--method`, `--timeout`, `--max-redirects`, and `--json`. Blocked URLs exit `2`.

## License

Apache-2.0. See [LICENSE](LICENSE).
