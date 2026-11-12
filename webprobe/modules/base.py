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


# REVIEW-NOTE [fix 3]: changed submit() to send the whole form (form_fields). Before, it sent ONLY
# REVIEW-NOTE [fix 3]: the field under test, and DVWA ignores that - it needs the Submit button and
# REVIEW-NOTE [fix 3]: the other fields. **kwargs is new so modules can pass allow_redirects=False.
def submit(client: HttpClient, input_point: InputPoint, value: str, **kwargs):
    """Send `value` through the given input point and return the response.

    Shared by every module so each one doesn't re-implement GET-vs-POST
    submission logic. The rest of the form's fields (captured at crawl time
    in `input_point.form_fields`, including the submit button and any hidden
    anti-CSRF token) are sent alongside the injected one, with only
    `input_point.name` overridden. Many apps ignore a submission that is
    missing its button or token, so sending the field on its own would make
    a real vulnerability look absent.
    """
    if input_point.kind == InputKind.API_PARAM:
        # JSON body field captured from an XHR/fetch call: copy the original
        # body (so sibling fields stay realistic) and override just this one.
        body = dict(input_point.json_body or {})
        body[input_point.name] = value
        target = input_point.action or input_point.url
        return client.post(target, json=body, **kwargs)

    from urllib.parse import urlsplit, parse_qsl, urlencode, urlunsplit

    # Baseline = every field the form submits by default; fall back to just
    # this field for a bare query parameter that isn't part of a form.
    fields = dict(input_point.form_fields) if input_point.form_fields else {}
    fields[input_point.name] = value

    # action, when set, is the real request target (e.g. a form's action or
    # an API endpoint captured from an XHR call) - distinct from url, which
    # is just the page it was found on. Falls back to url for the plain-crawl
    # case where the query param IS part of that page's own address.
    target = input_point.action or input_point.url
    if input_point.method == "GET":
        parts = urlsplit(target)
        params = dict(parse_qsl(parts.query))
        params.update(fields)
        target = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(params), ""))
        return client.get(target, **kwargs)
    return client.post(target, data=fields, **kwargs)
