"""Reflected cross-site scripting detection.

Approach: inject a unique marker wrapped in a few common XSS contexts, then
check whether the marker comes back unescaped in the response in a way that
would execute (not just appear as harmless escaped text).
"""

from __future__ import annotations

import uuid

from webprobe.config import XSS_MARKER_PREFIX
from webprobe.models import Evidence, Finding, InputKind, Severity
from webprobe.modules.base import TestModule, submit

# Each payload pairs a context with a marker-wrapping template. If the
# payload appears byte-for-byte in the response, the marker reflected into a
# place that would actually execute, not just into escaped text.
_PAYLOAD_TEMPLATES = [
    "<script>/*{marker}*/</script>",
    "\"><svg/onload=alert('{marker}')>",
    "'><img src=x onerror=alert('{marker}')>",
]


class ReflectedXssModule(TestModule):
    name = "xss_reflected"
    owasp_category = "A03:2021 - Injection"

    def applies_to(self, input_point) -> bool:
        # JSON API responses are rarely HTML, so a payload reflecting there
        # wouldn't execute the way it would on an HTML page. Stick to the
        # contexts where this check is meaningful.
        return input_point.kind in (InputKind.QUERY_PARAM, InputKind.FORM_FIELD)

    def run(self, input_point):
        findings = []
        for template in _PAYLOAD_TEMPLATES:
            marker = f"{XSS_MARKER_PREFIX}{uuid.uuid4().hex[:8]}"
            payload = template.format(marker=marker)
            try:
                # Don't follow redirects: reflected XSS is an echo in the
                # immediate response. A payload that only appears after a
                # redirect to a display page is persisted, not reflected, and
                # is the stored-XSS module's job.
                # REVIEW-NOTE [fix 4]: added allow_redirects=False. Following the redirect made this
                # REVIEW-NOTE [fix 4]: module and xss_stored both report the same stored-XSS field.
                resp = submit(self.client, input_point, payload, allow_redirects=False)
            except Exception:
                continue

            content_type = resp.headers.get("Content-Type", "")
            if "html" not in content_type.lower():
                # A byte-for-byte match inside a JSON (or other non-HTML)
                # response doesn't execute - a browser only runs this
                # payload if it's rendered as HTML. Avoids flagging a
                # JSON API's honest echo of your input as exploitable XSS.
                continue

            if payload in resp.text:
                findings.append(
                    Finding(
                        module=self.name,
                        title=f"Reflected XSS in '{input_point.name}'",
                        severity=Severity.HIGH,
                        input_point=input_point,
                        owasp_category=self.owasp_category,
                        description=(
                            f"The payload submitted through '{input_point.name}' was "
                            "reflected back verbatim and unescaped, meaning injected "
                            "HTML/JavaScript would execute in a victim's browser."
                        ),
                        remediation=(
                            "Context-appropriately encode all user-supplied output "
                            "(HTML-entity encode for HTML body context, attribute "
                            "encoding for attribute context, JS-string encoding for "
                            "script context). Prefer a templating engine with "
                            "autoescaping enabled, and add a Content-Security-Policy "
                            "as defense in depth."
                        ),
                        evidence=[Evidence(
                            request_summary=input_point.label(),
                            response_summary=f"payload found unescaped in response (status={resp.status_code})",
                            payload=payload,
                        )],
                        confidence="confirmed",
                        cwe="CWE-79",
                    )
                )
                break  # one confirmed context is enough; don't spam more findings
        return findings
