"""Stored (persistent) cross-site scripting detection.

Approach: submit a unique marker through the input point, then re-fetch the
page it would be displayed on (and the original page) to see if the marker
comes back unescaped on a later, independent request - i.e. it persisted
server-side rather than just reflecting in the immediate response.
"""

from __future__ import annotations

import uuid

from webprobe.config import XSS_MARKER_PREFIX
from webprobe.models import Evidence, Finding, Severity
from webprobe.modules.base import TestModule, submit


class StoredXssModule(TestModule):
    name = "xss_stored"
    owasp_category = "A03:2021 - Injection"

    def applies_to(self, input_point) -> bool:
        # Restricted to POST fields on purpose: for a GET query parameter,
        # re-requesting the same URL will always "reflect" the payload
        # because it's embedded in that URL's own query string - that is
        # not evidence of server-side storage, just of stateless echo, and
        # would be a guaranteed false positive on every reflected-XSS param.
        # xss_reflected.py already covers the GET case correctly.
        return input_point.method == "POST"

    def run(self, input_point):
        marker = f"{XSS_MARKER_PREFIX}{uuid.uuid4().hex[:8]}"
        payload = f"<script>/*{marker}*/</script>"

        try:
            submit_resp = submit(self.client, input_point, payload)
        except Exception:
            return []

        # Re-fetch the page the input normally appears on, the submission
        # target, and wherever the submission ultimately redirected to
        # (common pattern: POST a comment, get redirected to the page that
        # displays it) on a fresh request, to confirm the payload persisted
        # server-side rather than just reflecting once in this response.
        check_urls = {input_point.url, input_point.action or input_point.url, submit_resp.url}
        findings = []
        for url in check_urls:
            try:
                resp = self.client.get(url)
            except Exception:
                continue
            if payload in resp.text:
                findings.append(
                    Finding(
                        module=self.name,
                        title=f"Stored XSS via '{input_point.name}'",
                        severity=Severity.CRITICAL,
                        input_point=input_point,
                        owasp_category=self.owasp_category,
                        description=(
                            f"A payload submitted through '{input_point.name}' was "
                            f"stored server-side and reappeared unescaped on a "
                            f"later, independent request to {url}. Any other user "
                            "who views that page would execute the injected script."
                        ),
                        remediation=(
                            "Encode user-supplied content at render time (not just "
                            "at submission time), using a templating engine with "
                            "autoescaping. Consider sanitizing stored HTML with an "
                            "allowlist-based library if rich text must be preserved."
                        ),
                        evidence=[Evidence(
                            request_summary=input_point.label(),
                            response_summary=f"payload persisted and reflected unescaped on GET {url}",
                            payload=payload,
                        )],
                        confidence="confirmed",
                        cwe="CWE-79",
                    )
                )
                break
        return findings
