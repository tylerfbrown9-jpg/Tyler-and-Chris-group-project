"""Default configuration and config-file loading."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml

DEFAULT_ALLOWED_HOSTS = ["localhost", "127.0.0.1"]

# REVIEW-NOTE [fix 3]: added DEFAULT_EXCLUDE. Before, the crawler followed DVWA's Logout link and
# REVIEW-NOTE [fix 3]: ended its own session, so every later test request only saw the login page.
# URLs the crawler never visits and forms it never submits (regular
# expressions, matched case-insensitively against the full URL). Visiting a
# logout link mid-crawl ends the authenticated session, so every later test
# request would only see the login page. Always applied; patterns from the
# config file or --exclude are added on top.
DEFAULT_EXCLUDE = [r"log[-_]?out", r"log[-_]?off", r"sign[-_]?out"]

DEFAULT_RISKY_HEADERS_MISSING = [
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Strict-Transport-Security",
]

# Marker string injected by XSS/reflection tests. Unusual enough that it
# will never appear by accident in normal page content.
XSS_MARKER_PREFIX = "wp_xss_"


@dataclass
class ScanConfig:
    target: str
    allowed_hosts: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_HOSTS))
    modules: list[str] = field(default_factory=lambda: ["all"])
    depth: int = 3
    max_pages: int = 200
    rate_limit_per_sec: float = 5.0
    timeout_sec: float = 8.0
    output_dir: str = "reports"
    # {"url": ..., "data": {...}} for an authenticated crawl. Hidden fields on
    # the login form (e.g. an anti-CSRF token) are picked up automatically.
    login: Optional[dict] = None
    user_agent: str = "WebProbe/0.1 (IT359 coursework; authorized lab testing only)"
    ai_triage: bool = False
    cookies: Optional[dict] = None  # static cookies to send with every request
    render_js: bool = False        # use headless-browser crawling for JS-heavy/SPA targets
    # REVIEW-NOTE [fix 3]: added `exclude` (and the login comment above) for logout-safe, token-aware crawling.
    exclude: list[str] = field(default_factory=list)  # extra URL patterns to skip (see DEFAULT_EXCLUDE)

    @staticmethod
    def from_file(path: str, target_override: Optional[str] = None) -> "ScanConfig":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        if target_override:
            data["target"] = target_override
        return ScanConfig(**data)
