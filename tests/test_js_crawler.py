"""Proves the point of --render-js: the plain crawler can't see the API
calls a JS-driven page makes, the Playwright-based one can, and the
detection modules then find the real vulnerability hiding behind them.

Skipped entirely if playwright or its browser binary isn't installed -
this is an optional feature, not a hard dependency of the core scanner.
"""

import pytest

pytest.importorskip("playwright")

from webprobe.crawler import Crawler
from webprobe.http_client import HttpClient
from webprobe.js_crawler import JsCrawler, PlaywrightUnavailable
from webprobe.models import InputKind
from webprobe.modules.sqli import SqlInjectionModule
from webprobe.scope import ScopeGuard


def _scope():
    return ScopeGuard(["127.0.0.1"])


@pytest.fixture(scope="module")
def chromium_available():
    try:
        JsCrawler(scope=_scope(), start_url="http://127.0.0.1:5055/")
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            browser.close()
    except (PlaywrightUnavailable, Exception) as exc:
        pytest.skip(f"headless Chromium not available: {exc}")
    return True


def test_plain_crawler_does_not_find_js_rendered_api(vuln_app_server):
    client = HttpClient(scope=_scope(), rate_limit_per_sec=0)
    crawler = Crawler(client, start_url=f"{vuln_app_server}/spa", depth=1, max_pages=5)
    pages = crawler.crawl()
    spa_page = next(p for p in pages if p.url == f"{vuln_app_server}/spa")
    # The raw HTML has no <form> and no query-string params - the attack
    # surface only exists after the inline <script> runs.
    assert spa_page.forms_found == 0
    assert spa_page.input_points == []


def test_js_crawler_finds_api_endpoints(vuln_app_server, chromium_available):
    js_crawler = JsCrawler(scope=_scope(), start_url=f"{vuln_app_server}/spa", depth=1, max_pages=5)
    pages, _cookies = js_crawler.crawl()
    spa_page = next(p for p in pages if p.url == f"{vuln_app_server}/spa")

    names = {ip.name for ip in spa_page.input_points}
    assert "user" in names        # from the fetch('/api/profile?user=alice') call
    kinds = {ip.kind for ip in spa_page.input_points}
    assert InputKind.QUERY_PARAM in kinds


def test_sqli_module_catches_js_discovered_endpoint(vuln_app_server, chromium_available):
    """Ground truth: /api/profile has the same SQLi bug as /search, but is
    only reachable through the SPA's JS. Confirms the whole chain -
    JS-aware crawl -> module testing - actually catches it."""
    js_crawler = JsCrawler(scope=_scope(), start_url=f"{vuln_app_server}/spa", depth=1, max_pages=5)
    pages, _cookies = js_crawler.crawl()
    spa_page = next(p for p in pages if p.url == f"{vuln_app_server}/spa")
    user_param = next(ip for ip in spa_page.input_points if ip.name == "user")

    client = HttpClient(scope=_scope(), rate_limit_per_sec=0)
    findings = SqlInjectionModule(client).run(user_param)
    assert len(findings) == 1
    assert findings[0].severity.name == "CRITICAL"
