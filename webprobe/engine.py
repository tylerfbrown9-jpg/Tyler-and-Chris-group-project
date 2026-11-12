"""Scan engine: runs the crawler, then every enabled test module against
every input point found, and assembles a ScanResult."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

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

        # Carry any hidden fields from the login form (e.g. an anti-CSRF
        # token like DVWA's user_token) so the POST is accepted. Values the
        # caller supplied in login["data"] win over the form defaults.
        # REVIEW-NOTE [fix 3]: added the hidden-field pre-read and the failure warning. Before, the
        # REVIEW-NOTE [fix 3]: POST was sent without DVWA's user_token, so login silently failed.
        data: dict = {}
        try:
            page = self.client.get(login["url"])
            form = BeautifulSoup(page.text, "html.parser").find("form")
            if form:
                for field in form.find_all("input"):
                    name = field.get("name")
                    if name and (field.get("type") or "text").lower() == "hidden":
                        data[name] = field.get("value", "")
        except Exception as exc:
            logger.warning("could not pre-read login form (%s); posting without it", exc)

        data.update(login.get("data", {}))
        resp = self.client.post(login["url"], data=data)

        # A login page that comes back with a password box again usually
        # means the login failed - and then the crawl only sees public pages.
        if 'type="password"' in resp.text.lower() or "type='password'" in resp.text.lower():
            logger.warning("login at %s may have failed (a password field is still shown); "
                           "the scan will only see pages that don't need a login", login["url"])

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
                # REVIEW-NOTE [fix 3]: added - the JS crawler skips logout links too.
                exclude=self.config.exclude,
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
                # REVIEW-NOTE [fix 3]: added - passes extra --exclude patterns to the crawler.
                exclude=self.config.exclude,   # DEFAULT_EXCLUDE is applied inside Crawler
            )
            pages = crawler.crawl()

        result.pages = pages
        logger.info("crawl finished: %d pages", len(pages))

        modules = [cls(self.client) for cls in self.module_classes]

        for page in pages:
            # REVIEW-NOTE [fix 4]: added the duplicate_of branch - redirected copies of a page are
            # REVIEW-NOTE [fix 4]: no longer given page-level checks (headers etc.) a second time.
            if page.duplicate_of:
                # This URL just redirected to a page already crawled. Test
                # its own query parameters (unique to this URL), but don't
                # re-run page-level checks on content counted elsewhere.
                all_points = list(page.input_points)
            else:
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

        # REVIEW-NOTE [fix 4]: added _dedupe(). Before, 'q' (reachable from a search form AND a link)
        # REVIEW-NOTE [fix 4]: was reported once per route. Practice-app scan: 47 findings -> 24.
        result.findings = self._dedupe(result.findings)
        result.requests_made = self.client.request_count
        result.finished_at = _now()
        logger.info("scan finished: %d findings, %d requests", len(result.findings), result.requests_made)
        return result

    @staticmethod
    def _dedupe(findings: list) -> list:
        """Collapse findings that are the same underlying issue reached more
        than one way - e.g. a parameter exposed both as a search form and a
        direct link resolves to the same request. Keyed on the actual request
        (module, target path, parameter, method), so genuinely distinct
        findings (a header missing on two different pages, say) are kept."""
        kept: dict = {}
        for f in findings:
            ip = f.input_point
            target = ip.action or ip.url
            path = urlsplit(target)._replace(query="", fragment="").geturl()
            # Title is part of the key so two *different* issues on the same
            # input point (e.g. several missing headers, both reported on the
            # page's synthetic point) are kept; only true repeats collapse.
            key = (f.module, path, ip.name, ip.method, f.title)
            if key not in kept:
                kept[key] = f
        return list(kept.values())
