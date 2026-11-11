"""Plugin interface every test module implements.

New checks are added by dropping a new file in webprobe/modules/ with a
class that subclasses TestModule - no changes to the core engine needed.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from webprobe.http_client import HttpClient
from webprobe.models import Finding, InputPoint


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
    if input_point.method == "GET":
        from urllib.parse import urlsplit, parse_qsl, urlencode, urlunsplit

        parts = urlsplit(input_point.url)
        params = dict(parse_qsl(parts.query))
        params[input_point.name] = value
        new_query = urlencode(params)
        target = urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, ""))
        return client.get(target)
    else:
        target = input_point.action or input_point.url
        return client.post(target, data={input_point.name: value})
