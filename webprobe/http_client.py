"""Rate-limited, scope-checked HTTP client wrapper.

Every request the scanner makes goes through this class so that scope
enforcement, rate limiting, timeouts, and request logging are applied
uniformly, and so the rest of the codebase never calls `requests` directly.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Optional

import requests

from webprobe.scope import ScopeGuard

logger = logging.getLogger("webprobe.http")


@dataclass
class RequestLogEntry:
    method: str
    url: str
    status_code: Optional[int]
    elapsed_sec: float
    error: Optional[str] = None


class RateLimiter:
    """Simple token-bucket-ish limiter: sleeps just enough to keep to N req/s."""

    def __init__(self, rate_per_sec: float):
        self.min_interval = 1.0 / rate_per_sec if rate_per_sec > 0 else 0.0
        self._last_request_at: Optional[float] = None

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        now = time.monotonic()
        if self._last_request_at is not None:
            elapsed = now - self._last_request_at
            remaining = self.min_interval - elapsed
            if remaining > 0:
                time.sleep(remaining)
        self._last_request_at = time.monotonic()


class HttpClient:
    def __init__(
        self,
        scope: ScopeGuard,
        rate_limit_per_sec: float = 5.0,
        timeout_sec: float = 8.0,
        user_agent: str = "WebProbe/0.1",
        cookies: Optional[dict] = None,
    ):
        self.scope = scope
        self.timeout_sec = timeout_sec
        self._limiter = RateLimiter(rate_limit_per_sec)
        self.session = requests.Session()
        self.session.headers["User-Agent"] = user_agent
        if cookies:
            self.session.cookies.update(cookies)
        self.request_log: list[RequestLogEntry] = []

    @property
    def request_count(self) -> int:
        return len(self.request_log)

    def _record(self, method: str, url: str, resp: Optional[requests.Response],
                elapsed: float, error: Optional[str]) -> None:
        self.request_log.append(
            RequestLogEntry(
                method=method,
                url=url,
                status_code=resp.status_code if resp is not None else None,
                elapsed_sec=elapsed,
                error=error,
            )
        )

    def request(self, method: str, url: str, **kwargs) -> requests.Response:
        """Scope-checked, rate-limited request. Raises OutOfScopeError if url
        is not in scope (checked before anything touches the network)."""
        self.scope.check(url)
        self._limiter.wait()
        kwargs.setdefault("timeout", self.timeout_sec)
        kwargs.setdefault("allow_redirects", True)
        start = time.monotonic()
        try:
            resp = self.session.request(method, url, **kwargs)
        except requests.RequestException as exc:
            elapsed = time.monotonic() - start
            self._record(method, url, None, elapsed, str(exc))
            logger.warning("request failed: %s %s -> %s", method, url, exc)
            raise
        elapsed = time.monotonic() - start
        self._record(method, url, resp, elapsed, None)
        logger.debug("%s %s -> %s (%.3fs)", method, url, resp.status_code, elapsed)
        return resp

    def get(self, url: str, **kwargs) -> requests.Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> requests.Response:
        return self.request("POST", url, **kwargs)
