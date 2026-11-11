"""CSRF protection check on state-changing (POST) forms.

Flags a form if it has no field that looks like an anti-CSRF token and the
session cookie has no SameSite=Strict/Lax attribute either - i.e. no layer
of CSRF protection is present at all.
"""

from __future__ import annotations

import re

from webprobe.models import Evidence, Finding, InputKind, Severity
from webprobe.modules.base import TestModule

_TOKEN_NAME_PATTERN = re.compile(r"csrf|token|authenticity|nonce", re.I)


class CsrfModule(TestModule):
    name = "csrf"
    owasp_category = "A01:2021 - Broken Access Control"

    def __init__(self, client):
        super().__init__(client)
        self._seen_forms: set = set()

    def applies_to(self, input_point) -> bool:
        return input_point.kind == InputKind.FORM_FIELD and input_point.method == "POST"

    def run(self, input_point):
        # This check is page-level (does the *form* have a token anywhere),
        # not per-field, so only act on the first field of a given form to
        # avoid reporting the same missing-token finding once per field.
        if not self._is_first_field_seen(input_point):
            return []

        resp = self.client.get(input_point.url)
        has_token_field = _TOKEN_NAME_PATTERN.search(input_point.name) is not None
        # Caller passes every field of the form through `run`, so check the
        # raw page HTML for *any* token-looking hidden field on this form.
        token_in_page = bool(_TOKEN_NAME_PATTERN.search(resp.text))

        samesite_protected = any(
            "samesite=strict" in str(c).lower() or "samesite=lax" in str(c).lower()
            for c in self.client.session.cookies
        )

        if has_token_field or token_in_page or samesite_protected:
            return []

        return [
            Finding(
                module=self.name,
                title=f"Possible CSRF: no anti-CSRF token on form at {input_point.action}",
                severity=Severity.HIGH,
                input_point=input_point,
                owasp_category=self.owasp_category,
                description=(
                    f"The state-changing form submitting to {input_point.action} has no "
                    "field that looks like a CSRF token, and no session cookie carries a "
                    "SameSite=Strict/Lax attribute. A malicious site could submit this "
                    "form on a logged-in victim's behalf."
                ),
                remediation=(
                    "Add a per-session (or per-request) anti-CSRF token to every "
                    "state-changing form and verify it server-side, and/or set "
                    "SameSite=Lax or Strict on the session cookie."
                ),
                evidence=[Evidence(
                    request_summary=input_point.label(),
                    response_summary="no csrf/token/nonce field found in form HTML; no SameSite cookie",
                )],
                confidence="tentative",  # name-pattern heuristic, worth a human look
                cwe="CWE-352",
            )
        ]

    def _is_first_field_seen(self, input_point) -> bool:
        key = (input_point.action, input_point.method)
        if key in self._seen_forms:
            return False
        self._seen_forms.add(key)
        return True
