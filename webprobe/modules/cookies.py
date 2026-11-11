"""Checks cookie flags (HttpOnly, Secure, SameSite)."""

from __future__ import annotations

from webprobe.models import Evidence, Finding, InputKind, InputPoint, Severity
from webprobe.modules.base import TestModule


class CookieFlagsModule(TestModule):
    name = "cookies"
    owasp_category = "A05:2021 - Security Misconfiguration"

    def applies_to(self, input_point: InputPoint) -> bool:
        return input_point.kind == InputKind.COOKIE

    def run(self, input_point: InputPoint) -> list[Finding]:
        findings = []
        # requests' cookiejar does not expose flags directly per-cookie via the
        # simple API, so re-request the page and read the raw Set-Cookie header.
        resp = self.client.get(input_point.url)
        raw_headers = resp.raw.headers.get_all("Set-Cookie") if hasattr(resp.raw, "headers") else None
        matching = None
        if raw_headers:
            for h in raw_headers:
                if h.lower().startswith(f"{input_point.name.lower()}="):
                    matching = h
                    break
        if matching is None:
            return findings

        lowered = matching.lower()
        missing = []
        if "httponly" not in lowered:
            missing.append("HttpOnly")
        if "secure" not in lowered:
            missing.append("Secure")
        if "samesite" not in lowered:
            missing.append("SameSite")

        if missing:
            findings.append(
                Finding(
                    module=self.name,
                    title=f"Cookie '{input_point.name}' missing {', '.join(missing)}",
                    severity=Severity.MEDIUM if "HttpOnly" in missing else Severity.LOW,
                    input_point=input_point,
                    owasp_category=self.owasp_category,
                    description=(
                        f"The cookie '{input_point.name}' was set without: {', '.join(missing)}. "
                        "A session cookie missing HttpOnly can be read by injected JavaScript; "
                        "missing SameSite weakens CSRF defenses; missing Secure allows transmission "
                        "over plain HTTP."
                    ),
                    remediation=(
                        f"Set the {', '.join(missing)} attribute(s) on this cookie "
                        "(e.g. Set-Cookie: name=value; HttpOnly; Secure; SameSite=Lax)."
                    ),
                    evidence=[Evidence(
                        request_summary=f"GET {input_point.url}",
                        response_summary=matching,
                    )],
                    confidence="confirmed",
                    cwe="CWE-1004" if "HttpOnly" in missing else "CWE-614",
                )
            )
        return findings
