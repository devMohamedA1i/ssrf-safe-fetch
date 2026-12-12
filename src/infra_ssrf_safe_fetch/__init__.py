"""SSRF-safe outbound fetching."""

from .core import SafeFetcher, SafeFetchResult, SsrfBlockedError, default_resolver, validate_url

__version__ = "0.1.0"
__all__ = ["SafeFetchResult", "SafeFetcher", "SsrfBlockedError", "default_resolver", "validate_url"]
