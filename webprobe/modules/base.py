"""Plugin interface every test module implements.

New checks are added by dropping a new file in webprobe/modules/ with a
class that subclasses TestModule - no changes to the core engine needed.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from webprobe.http_client import HttpClient
from webprobe.models import Finding, InputKind, InputPoint


class TestModule(ABC):
    name: str = "base"
    owasp_category: str = "N/A"

    def __init__(self, client: HttpClient):
        self.client = client

    @abstractmethod
    def run(self, input_point: InputPoint) -> list[Finding]:
        """Test one input point, return zero or more Findings."""
        raise NotImplementedError

    def applies_to(self, input_point: InputPoint) -> bool:
        """Override to restrict which kinds of input points this module tests.
        Default: applies to everything the engine hands it."""
        return True


def submit(client: HttpClient, input_point: InputPoint, value: str):
    """Send `value` through the given input point and return the response.

    Shared by every module so each one doesn't re-implement GET-vs-POST
    submission logic.
    """
    if input_point.kind == InputKind.API_PARAM:
        # JSON body field captured from an XHR/fetch call: copy the original
        # body (so sibling fields stay realistic) and override just this one.
        body = dict(input_point.json_body or {})
        body[input_point.name] = value
        target = input_point.action or input_point.url
        return client.post(target, json=body)

    if input_point.method == "GET":
        from urllib.parse import urlsplit, parse_qsl, urlencode, urlunsplit

        # action, when set, is the real request target (e.g. an API
        # endpoint captured from an XHR call) - distinct from url, which
        # is just the page that triggered it. Falls back to url for the
        # plain-crawl case where the query param IS part of that page's
        # own address.
        base = input_point.action or input_point.url
        parts = urlsplit(base)
        params = dict(parse_qsl(parts.query))
        params[input_point.name] = value
        new_query = urlencode(params)
        target = urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, ""))
        return client.get(target)
    else:
        target = input_point.action or input_point.url
        return client.post(target, data={input_point.name: value})
