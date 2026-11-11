"""Breadth-first crawler: discovers pages, forms, query parameters, cookies."""

from __future__ import annotations

import logging
from collections import deque
from urllib.parse import urljoin, urlsplit, parse_qsl

from bs4 import BeautifulSoup

from webprobe.http_client import HttpClient
from webprobe.models import InputKind, InputPoint, PageRecord
from webprobe.scope import OutOfScopeError

logger = logging.getLogger("webprobe.crawler")


def _same_origin(a: str, b: str) -> bool:
    pa, pb = urlsplit(a), urlsplit(b)
    return (pa.scheme, pa.hostname, pa.port) == (pb.scheme, pb.hostname, pb.port)


def _normalize(url: str) -> str:
    """Strip fragments so '#section' variants of the same page aren't re-crawled."""
    parts = urlsplit(url)
    return parts._replace(fragment="").geturl()


class Crawler:
    def __init__(self, client: HttpClient, start_url: str, depth: int = 3, max_pages: int = 200):
        self.client = client
        self.start_url = start_url
        self.depth = depth
        self.max_pages = max_pages

    def crawl(self) -> list[PageRecord]:
        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(_normalize(self.start_url), 0)])
        pages: list[PageRecord] = []

        while queue and len(pages) < self.max_pages:
            url, level = queue.popleft()
            if url in visited:
                continue
            visited.add(url)

            try:
                resp = self.client.get(url)
            except OutOfScopeError:
                logger.info("skipping out-of-scope link: %s", url)
                continue
            except Exception as exc:  # network error, dead link, etc.
                logger.warning("could not fetch %s: %s", url, exc)
                continue

            record = PageRecord(url=url, status_code=resp.status_code)
            pages.append(record)

            content_type = resp.headers.get("Content-Type", "")
            if "text/html" not in content_type:
                continue

            soup = BeautifulSoup(resp.text, "html.parser")

            record.input_points.extend(self._extract_query_params(url))
            record.input_points.extend(self._extract_forms(url, soup))
            record.input_points.extend(self._extract_cookies(url, resp))
            record.forms_found = len(soup.find_all("form"))

            if level >= self.depth:
                continue

            for link in self._extract_links(url, soup):
                norm = _normalize(link)
                if norm not in visited and _same_origin(norm, self.start_url):
                    record.links_found.append(norm)
                    queue.append((norm, level + 1))

        return pages

    @staticmethod
    def _extract_links(base_url: str, soup: BeautifulSoup) -> list[str]:
        links = []
        for tag in soup.find_all("a", href=True):
            href = tag["href"].strip()
            if href.startswith(("javascript:", "mailto:", "tel:", "#")):
                continue
            links.append(urljoin(base_url, href))
        return links

    @staticmethod
    def _extract_query_params(url: str) -> list[InputPoint]:
        query = urlsplit(url).query
        return [
            InputPoint(url=url, kind=InputKind.QUERY_PARAM, name=name,
                       method="GET", sample_value=value)
            for name, value in parse_qsl(query)
        ]

    @staticmethod
    def _extract_forms(base_url: str, soup: BeautifulSoup) -> list[InputPoint]:
        points: list[InputPoint] = []
        for form in soup.find_all("form"):
            method = (form.get("method") or "GET").upper()
            action = urljoin(base_url, form.get("action") or base_url)
            for field in form.find_all(["input", "textarea", "select"]):
                name = field.get("name")
                if not name:
                    continue
                field_type = (field.get("type") or "text").lower()
                if field_type in ("submit", "button", "image", "reset", "file"):
                    continue
                value = field.get("value", "")
                points.append(
                    InputPoint(url=base_url, kind=InputKind.FORM_FIELD, name=name,
                               method=method, action=action, sample_value=value)
                )
        return points

    @staticmethod
    def _extract_cookies(url: str, resp) -> list[InputPoint]:
        """Cookies set on this response become input points (used by the
        cookie-flags module and as injection points for cookie-based tests)."""
        points = []
        for cookie in resp.cookies:
            points.append(
                InputPoint(url=url, kind=InputKind.COOKIE, name=cookie.name,
                           method="GET", sample_value=cookie.value or "")
            )
        return points
