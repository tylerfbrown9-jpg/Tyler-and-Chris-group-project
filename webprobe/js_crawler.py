"""JavaScript-aware crawler for single-page apps.

The plain BFS Crawler only sees what's in the server's raw HTML response -
it never executes JavaScript, so links, forms, and API calls that a
framework (React/Angular/Vue/etc) renders or fires client-side are
invisible to it. This module launches a real (headless) browser, lets each
page actually render and run its scripts, then:

  1. extracts links/forms from the post-render DOM (same approach as the
     plain crawler, just against richer HTML), and
  2. listens for XHR/fetch requests the page makes while loading and
     turns their query params / JSON body fields into InputPoints too,
     since those API calls are often where the real attack surface is on
     a modern frontend.

Requires the optional `playwright` package and a downloaded browser
(`playwright install chromium`). Everything else in WebProbe works without
it; this is only imported when --render-js is passed.
"""

from __future__ import annotations

import json
import logging
from collections import deque
from urllib.parse import urlsplit, parse_qsl

from bs4 import BeautifulSoup

from webprobe.crawler import _normalize, _same_origin
from webprobe.models import InputKind, InputPoint, PageRecord
from webprobe.scope import OutOfScopeError, ScopeGuard

logger = logging.getLogger("webprobe.js_crawler")


class PlaywrightUnavailable(RuntimeError):
    """Raised when --render-js is requested but playwright (or its browser
    binary) isn't installed. Caller should tell the user to
    `pip install playwright && playwright install chromium`."""


def _extract_links(base_url: str, soup: BeautifulSoup) -> list[str]:
    links = []
    for tag in soup.find_all("a", href=True):
        href = tag["href"].strip()
        if href.startswith(("javascript:", "mailto:", "tel:", "#")):
            continue
        links.append(href)
    return links


def _extract_forms(base_url: str, soup: BeautifulSoup) -> list[InputPoint]:
    points: list[InputPoint] = []
    for form in soup.find_all("form"):
        method = (form.get("method") or "GET").upper()
        action = form.get("action") or base_url
        for field in form.find_all(["input", "textarea", "select"]):
            name = field.get("name")
            if not name:
                continue
            field_type = (field.get("type") or "text").lower()
            if field_type in ("submit", "button", "image", "reset", "file"):
                continue
            points.append(
                InputPoint(url=base_url, kind=InputKind.FORM_FIELD, name=name,
                           method=method, action=action, sample_value=field.get("value", ""))
            )
    return points


class JsCrawler:
    """Same shape as webprobe.crawler.Crawler (a `.crawl()` returning
    list[PageRecord]), but renders pages in headless Chromium first."""

    def __init__(self, scope: ScopeGuard, start_url: str, depth: int = 3,
                 max_pages: int = 50, timeout_sec: float = 10.0,
                 user_agent: str = "WebProbe/0.1", cookies: dict | None = None):
        self.scope = scope
        self.start_url = start_url
        self.depth = depth
        self.max_pages = max_pages
        self.timeout_ms = timeout_sec * 1000
        self.user_agent = user_agent
        self.cookies = cookies or {}

        try:
            from playwright.sync_api import sync_playwright  # noqa: F401
        except ImportError as exc:
            raise PlaywrightUnavailable(
                "--render-js needs the 'playwright' package and a browser: "
                "pip install playwright && playwright install chromium"
            ) from exc

    def crawl(self) -> tuple[list[PageRecord], dict]:
        """Returns (pages, session_cookies) - the cookies are handed back
        so the engine can carry the authenticated/JS-established session
        into the plain requests-based HttpClient for the testing phase."""
        from playwright.sync_api import sync_playwright

        pages: list[PageRecord] = []
        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(_normalize(self.start_url), 0)])

        with sync_playwright() as p:
            try:
                browser = p.chromium.launch(headless=True)
            except Exception as exc:
                raise PlaywrightUnavailable(
                    f"Could not launch headless Chromium ({exc}). Run: "
                    "playwright install chromium"
                ) from exc

            context = browser.new_context(user_agent=self.user_agent)
            if self.cookies:
                origin = urlsplit(self.start_url)
                context.add_cookies([
                    {"name": k, "value": v, "domain": origin.hostname, "path": "/"}
                    for k, v in self.cookies.items()
                ])

            while queue and len(pages) < self.max_pages:
                url, level = queue.popleft()
                if url in visited:
                    continue
                visited.add(url)

                try:
                    self.scope.check(url)
                except OutOfScopeError:
                    logger.info("skipping out-of-scope link: %s", url)
                    continue

                page = context.new_page()
                captured_api_points: list[InputPoint] = []

                def _on_request(req, _url=url):
                    # XHR/fetch calls made while this page loads/runs.
                    if req.resource_type not in ("xhr", "fetch"):
                        return
                    try:
                        parts = urlsplit(req.url)
                        for name, value in parse_qsl(parts.query):
                            captured_api_points.append(
                                InputPoint(url=_url, kind=InputKind.QUERY_PARAM,
                                           name=name, method="GET", action=req.url,
                                           sample_value=value)
                            )
                        if req.method == "POST":
                            post_data = req.post_data
                            if post_data:
                                try:
                                    body = json.loads(post_data)
                                except (json.JSONDecodeError, TypeError):
                                    body = None
                                if isinstance(body, dict):
                                    for key, value in body.items():
                                        captured_api_points.append(
                                            InputPoint(
                                                url=_url, kind=InputKind.API_PARAM,
                                                name=key, method="POST",
                                                action=req.url,
                                                sample_value=str(value),
                                                json_body=body,
                                            )
                                        )
                    except Exception as exc:  # pragma: no cover - defensive
                        logger.debug("could not parse captured request %s: %s", req.url, exc)

                page.on("request", _on_request)

                status_code = 200
                try:
                    resp = page.goto(url, wait_until="networkidle", timeout=self.timeout_ms)
                    if resp is not None:
                        status_code = resp.status
                    # give any late XHR calls a moment to fire/complete
                    page.wait_for_timeout(300)
                except Exception as exc:
                    logger.warning("could not render %s: %s", url, exc)
                    page.close()
                    continue

                html = page.content()
                page.close()

                record = PageRecord(url=url, status_code=status_code)
                pages.append(record)

                soup = BeautifulSoup(html, "html.parser")
                record.input_points.extend(self._extract_query_params(url))
                record.input_points.extend(_extract_forms(url, soup))
                record.input_points.extend(captured_api_points)
                record.forms_found = len(soup.find_all("form"))

                if level < self.depth:
                    for href in _extract_links(url, soup):
                        from urllib.parse import urljoin
                        norm = _normalize(urljoin(url, href))
                        if norm not in visited and _same_origin(norm, self.start_url):
                            record.links_found.append(norm)
                            queue.append((norm, level + 1))

            session_cookies = {c["name"]: c["value"] for c in context.cookies()}
            browser.close()

        return pages, session_cookies

    @staticmethod
    def _extract_query_params(url: str) -> list[InputPoint]:
        query = urlsplit(url).query
        return [
            InputPoint(url=url, kind=InputKind.QUERY_PARAM, name=name,
                       method="GET", sample_value=value)
            for name, value in parse_qsl(query)
        ]
