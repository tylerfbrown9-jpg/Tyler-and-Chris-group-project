"""Open redirect detection: does changing a URL-like parameter redirect
the browser off-site without validation?

Detection reads the `Location` header of a 302/301/303/307/308 response
directly rather than letting the client follow it - this both avoids
needing real network access to the (fake) canary host and is a faster,
more reliable signal than checking where the browser ends up.
"""

from __future__ import annotations

from webprobe.models import Evidence, Finding, Severity
from webprobe.modules.base import TestModule, submit

_CANARY_HOST = "webprobe-redirect-canary.invalid"
_PAYLOADS = [
    f"https://{_CANARY_HOST}/",
    f"//{_CANARY_HOST}/",
]

# Only worth testing params that look like they hold a URL/path, otherwise
# this would fire noise on every ordinary text field.
_LIKELY_NAMES = ("redirect", "url", "next", "return", "dest", "destination", "continue", "target")


class OpenRedirectModule(TestModule):
    name = "open_redirect"
    owasp_category = "A01:2021 - Broken Access Control"

    def applies_to(self, input_point) -> bool:
        return any(hint in input_point.name.lower() for hint in _LIKELY_NAMES)

    def run(self, input_point):
        for payload in _PAYLOADS:
            try:
                # Read the Location header directly instead of following it;
                # this both avoids chasing the canary host and sidesteps the
                # scope guard's block on an out-of-scope redirect target.
                # REVIEW-NOTE [fix 1/3]: now uses the shared submit() instead of its own copy
                # REVIEW-NOTE [fix 1/3]: (_submit_no_redirect, removed), so it gets the whole-form fix too.
                resp = submit(self.client, input_point, payload, allow_redirects=False)
            except Exception:
                continue

            if resp.status_code not in (301, 302, 303, 307, 308):
                continue
            location = resp.headers.get("Location", "")

            if _CANARY_HOST in location:
                return [
                    Finding(
                        module=self.name,
                        title=f"Open redirect via '{input_point.name}'",
                        severity=Severity.MEDIUM,
                        input_point=input_point,
                        owasp_category=self.owasp_category,
                        description=(
                            f"Setting '{input_point.name}' to an attacker-controlled URL "
                            f"caused the application to respond with a {resp.status_code} "
                            "redirect pointing there, without validation. This can be used "
                            "in phishing (a link to the trusted domain that silently "
                            "forwards to an attacker site)."
                        ),
                        remediation=(
                            "Validate redirect targets against an allowlist of known-safe "
                            "paths/domains, or use indirect references (e.g. a lookup key) "
                            "instead of accepting a raw URL."
                        ),
                        evidence=[Evidence(
                            request_summary=input_point.label(),
                            response_summary=f"{resp.status_code} Location: {location}",
                            payload=payload,
                        )],
                        confidence="confirmed",
                        cwe="CWE-601",
                    )
                ]
        return []
