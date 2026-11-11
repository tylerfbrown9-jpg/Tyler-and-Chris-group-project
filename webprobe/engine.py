"""Scan engine: runs the crawler, then every enabled test module against
every input point found, and assembles a ScanResult."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from webprobe.config import ScanConfig
from webprobe.crawler import Crawler
from webprobe.http_client import HttpClient
from webprobe.models import InputKind, InputPoint, ScanResult
from webprobe.modules import resolve_modules
from webprobe.scope import OutOfScopeError, ScopeGuard

logger = logging.getLogger("webprobe.engine")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ScanEngine:
    def __init__(self, config: ScanConfig):
        self.config = config
        self.scope = ScopeGuard(config.allowed_hosts)
        self.client = HttpClient(
            scope=self.scope,
            rate_limit_per_sec=config.rate_limit_per_sec,
            timeout_sec=config.timeout_sec,
            user_agent=config.user_agent,
            cookies=config.cookies,
        )
        self.module_classes = resolve_modules(config.modules)

    def _login_if_configured(self) -> None:
        login = self.config.login
        if not login:
            return
        logger.info("logging in via %s before crawling", login["url"])
        self.client.post(login["url"], data=login.get("data", {}))

    def run(self) -> ScanResult:
        result = ScanResult(target=self.config.target, started_at=_now())

        try:
            self.scope.check(self.config.target)
        except OutOfScopeError as exc:
            # Fail loudly and immediately - this is the whole point of the guard.
            raise SystemExit(str(exc))

        self._login_if_configured()

        if self.config.render_js:
            from webprobe.js_crawler import JsCrawler

            js_crawler = JsCrawler(
                scope=self.scope,
                start_url=self.config.target,
                depth=self.config.depth,
                max_pages=self.config.max_pages,
                timeout_sec=self.config.timeout_sec,
                user_agent=self.config.user_agent,
                cookies={**(self.config.cookies or {}), **dict(self.client.session.cookies)},
            )
            pages, session_cookies = js_crawler.crawl()
            # Carry whatever cookies the rendered session ended up with
            # (login, CSRF tokens the app set via JS, etc.) into the plain
            # HTTP client so the testing phase below runs as that session.
            self.client.session.cookies.update(session_cookies)
        else:
            crawler = Crawler(
                self.client,
                start_url=self.config.target,
                depth=self.config.depth,
                max_pages=self.config.max_pages,
            )
            pages = crawler.crawl()

        result.pages = pages
        logger.info("crawl finished: %d pages", len(pages))

        modules = [cls(self.client) for cls in self.module_classes]

        for page in pages:
            # A synthetic input point representing the page itself, for
            # page-level checks (security headers) that don't key off a
            # specific parameter.
            page_point = InputPoint(url=page.url, kind=InputKind.QUERY_PARAM, name="__page__")
            all_points = list(page.input_points) + [page_point]

            for point in all_points:
                for module in modules:
                    if not module.applies_to(point):
                        continue
                    try:
                        findings = module.run(point)
                    except Exception as exc:
                        logger.warning("module %s failed on %s: %s", module.name, point.label(), exc)
                        continue
                    result.findings.extend(findings)

        result.requests_made = self.client.request_count
        result.finished_at = _now()
        logger.info("scan finished: %d findings, %d requests", len(result.findings), result.requests_made)
        return result
