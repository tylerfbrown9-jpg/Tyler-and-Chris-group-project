"""Breadth-first crawler: discovers pages, forms, query parameters, cookies."""

from __future__ import annotations

import logging
import re
from collections import deque
from typing import Iterable
from urllib.parse import urljoin, urlsplit, parse_qsl

from bs4 import BeautifulSoup

from webprobe.config import DEFAULT_EXCLUDE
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
    # REVIEW-NOTE [fix 3]: added the `exclude` parameter and is_excluded() (logout links are always skipped).
    def __init__(self, client: HttpClient, start_url: str, depth: int = 3, max_pages: int = 200,
                 exclude: Iterable[str] = ()):
        self.client = client
        self.start_url = start_url
        self.depth = depth
        self.max_pages = max_pages
        # DEFAULT_EXCLUDE (logout links, etc.) always applies; callers add to it.
        self._exclude = [re.compile(p, re.I) for p in list(DEFAULT_EXCLUDE) + list(exclude)]

    def is_excluded(self, url: str) -> bool:
        return any(p.search(url) for p in self._exclude)

    def crawl(self) -> list[PageRecord]:
        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(_normalize(self.start_url), 0)])
        pages: list[PageRecord] = []

        while queue and len(pages) < self.max_pages:
            url, level = queue.popleft()
            if url in visited:
                continue
            visited.add(url)
            if self.is_excluded(url):
                logger.info("skipping excluded URL: %s", url)
                continue

            try:
                resp = self.client.get(url)
            except OutOfScopeError:
                logger.info("skipping out-of-scope link: %s", url)
                continue
            except Exception as exc:  # network error, dead link, etc.
                logger.warning("could not fetch %s: %s", url, exc)
                continue

            # REVIEW-NOTE [fix 4]: added final_url tracking and the duplicate check below. Query
            # REVIEW-NOTE [fix 4]: params are now read before the HTML check, and forms/links resolve
            # REVIEW-NOTE [fix 4]: against final_url (where the page really is after a redirect).
            final_url = _normalize(resp.url)
            record = PageRecord(url=url, status_code=resp.status_code, final_url=final_url)
            pages.append(record)

            # The URL's own query parameters are input points regardless of
            # what the response looks like (e.g. /go?next=/ redirects, but
            # 'next' is still worth testing).
            record.input_points.extend(self._extract_query_params(url))

            if final_url != url:
                if final_url in visited:
                    # Redirected to a page already crawled: don't record its
                    # forms, cookies and headers a second time under this URL.
                    record.duplicate_of = final_url
                    continue
                visited.add(final_url)

            content_type = resp.headers.get("Content-Type", "")
            if "text/html" not in content_type:
                continue

            soup = BeautifulSoup(resp.text, "html.parser")

            # Relative links/actions resolve against where the page actually
            # is, which differs from `url` after a redirect.
            record.input_points.extend(self._extract_forms(final_url, soup))
            record.input_points.extend(self._extract_cookies(url, resp))
            record.forms_found = len(soup.find_all("form"))

            if level >= self.depth:
                continue

            for link in self._extract_links(final_url, soup):
                norm = _normalize(link)
                if norm not in visited and _same_origin(norm, self.start_url) and not self.is_excluded(norm):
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

    # REVIEW-NOTE [fix 3]: _extract_forms now skips forms that submit to excluded URLs and attaches
    # REVIEW-NOTE [fix 3]: the whole form (form_fields) to each field; _read_form() below is new.
    def _extract_forms(self, base_url: str, soup: BeautifulSoup) -> list[InputPoint]:
        points: list[InputPoint] = []
        for form in soup.find_all("form"):
            method = (form.get("method") or "GET").upper()
            action = urljoin(base_url, form.get("action") or base_url)
            if self.is_excluded(action):
                logger.info("skipping form that submits to excluded URL: %s", action)
                continue

            form_fields, injectable = self._read_form(form)
            for name, value in injectable:
                points.append(
                    InputPoint(url=base_url, kind=InputKind.FORM_FIELD, name=name,
                               method=method, action=action, sample_value=value,
                               form_fields=form_fields)
                )
        return points

    @staticmethod
    def _read_form(form) -> tuple[tuple[tuple[str, str], ...], list[tuple[str, str]]]:
        """Return (all fields a browser submits by default, the fields worth varying).

        Like a browser pressing Enter, only the FIRST named submit button is
        included. Sending every button would be wrong and can be destructive:
        DVWA's guestbook has a second "Clear Guestbook" button that wipes
        every entry. Hidden fields (e.g. anti-CSRF tokens) are carried along
        with their values so the submission is accepted, and are still tested
        themselves, as before.
        """
        submitted: list[tuple[str, str]] = []
        injectable: list[tuple[str, str]] = []
        submit_added = False

        for field in form.find_all(["input", "textarea", "select", "button"]):
            name = field.get("name")
            if not name:
                continue
            default_type = "submit" if field.name == "button" else "text"
            field_type = (field.get("type") or default_type).lower()

            if field_type == "submit":
                if not submit_added:
                    submitted.append((name, field.get("value", "")))
                    submit_added = True
                continue
            if field_type in ("button", "image", "reset", "file"):
                continue
            if field_type in ("checkbox", "radio") and not field.has_attr("checked"):
                continue

            if field.name == "textarea":
                value = field.get_text()
            elif field.name == "select":
                option = field.find("option", selected=True) or field.find("option")
                value = (option.get("value", option.get_text()) if option else "")
            else:
                value = field.get("value", "")

            submitted.append((name, value))
            injectable.append((name, value))

        return tuple(submitted), injectable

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
