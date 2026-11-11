"""Scope enforcement. Every outbound request must pass this guard first.

This exists so the scanner can never be pointed at a host outside the
authorized lab environment, even by accident (typo'd IP, redirect to an
external domain, a crawled link leaving the target site, etc).
"""

from __future__ import annotations

from urllib.parse import urlsplit


class OutOfScopeError(Exception):
    """Raised when a request would target a host not on the allowlist."""


class ScopeGuard:
    def __init__(self, allowed_hosts: list[str]):
        if not allowed_hosts:
            raise ValueError("allowed_hosts must not be empty - refusing to scan with no scope")
        self.allowed_hosts = {h.lower() for h in allowed_hosts}

    def host_of(self, url: str) -> str:
        return urlsplit(url).hostname or ""

    def is_in_scope(self, url: str) -> bool:
        host = self.host_of(url).lower()
        return host in self.allowed_hosts

    def check(self, url: str) -> None:
        """Raise OutOfScopeError if url is not in scope. Call before every request."""
        if not self.is_in_scope(url):
            raise OutOfScopeError(
                f"Refusing request to '{url}': host '{self.host_of(url)}' is not in "
                f"the allowed scope {sorted(self.allowed_hosts)}. "
                f"Add it explicitly to allowed_hosts if this is an authorized target."
            )
