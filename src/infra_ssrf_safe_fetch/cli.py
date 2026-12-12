"""CLI for infra-ssrf-safe-fetch."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from . import __version__
from .core import SafeFetcher, SsrfBlockedError


def build_parser():
    p = argparse.ArgumentParser(
        prog="infra-ssrf-safe-fetch",
        description="Fetch a URL only after SSRF destination validation.",
    )
    p.add_argument("url")
    p.add_argument("--method", default="GET")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--max-redirects", type=int, default=5)
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        result = asyncio.run(
            SafeFetcher(timeout=args.timeout, max_redirects=args.max_redirects).fetch(
                args.url, method=args.method
            )
        )
        if args.json:
            print(
                json.dumps(
                    {
                        "requested_url": result.requested_url,
                        "final_url": result.final_url,
                        "status": result.status_code,
                        "headers": result.headers,
                    },
                    indent=2,
                )
            )
        else:
            print(f"HTTP {result.status_code} {result.final_url}")
            sys.stdout.write(result.text())
        return 0 if result.status_code < 400 else 1
    except SsrfBlockedError as exc:
        print(f"error: blocked: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
