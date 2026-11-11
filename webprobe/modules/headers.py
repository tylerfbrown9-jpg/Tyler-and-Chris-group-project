"""Checks for missing or weak security response headers."""

from __future__ import annotations

from webprobe.models import Evidence, Finding, InputKind, InputPoint, Severity
from webprobe.modules.base import TestModule

_CHECKS = {
    "Content-Security-Policy": Severity.MEDIUM,
    "X-Content-Type-Options": Severity.LOW,
    "X-Frame-Options": Severity.MEDIUM,
    "Strict-Transport-Security": Severity.LOW,
}

_REMEDIATION = {
    "Content-Security-Policy": "Set a Content-Security-Policy header restricting script/style/frame sources to reduce the impact of any injection flaw.",
    "X-Content-Type-Options": "Set 'X-Content-Type-Options: nosniff' to stop browsers from MIME-sniffing responses away from the declared content type.",
    "X-Frame-Options": "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' (or an equivalent frame-ancestors CSP directive) to prevent clickjacking.",
    "Strict-Transport-Security": "Set 'Strict-Transport-Security' once the app is served over HTTPS, to prevent protocol-downgrade attacks.",
}


class SecurityHeadersModule(TestModule):
    name = "headers"
    owasp_category = "A05:2021 - Security Misconfiguration"

    def applies_to(self, input_point: InputPoint) -> bool:
        # This is a page-level check; only run it once per page (on the
        # synthetic "__page__" point the engine adds) rather than once per
        # real input point on that page.
        return input_point.name == "__page__"

    def run(self, input_point: InputPoint) -> list[Finding]:
        resp = self.client.get(input_point.url)
        findings = []
        for header, severity in _CHECKS.items():
            if header not in resp.headers:
                findings.append(
                    Finding(
                        module=self.name,
                        title=f"Missing {header} header",
                        severity=severity,
                        input_point=input_point,
                        owasp_category=self.owasp_category,
                        description=(
                            f"The response for {input_point.url} did not include a "
                            f"'{header}' header."
                        ),
                        remediation=_REMEDIATION[header],
                        evidence=[Evidence(
                            request_summary=f"GET {input_point.url}",
                            response_summary=f"status={resp.status_code}, headers missing {header}",
                        )],
                        confidence="confirmed",
                        cwe="CWE-16",
                    )
                )
        return findings
