"""Information disclosure: verbose error pages, server banners, exposed
backup/config/VCS files, and directory listings."""

from __future__ import annotations

import re

from webprobe.models import Evidence, Finding, InputKind, Severity
from webprobe.modules.base import TestModule, submit

_STACK_TRACE_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\)"),
    re.compile(r"at [\w.$]+\.[\w$]+\([\w.]+:\d+\)"),  # Java-style stack frame
    re.compile(r"Fatal error:.*on line \d+", re.I),
    re.compile(r"Warning:.*on line \d+", re.I),
    re.compile(r"System\.Exception", re.I),
    re.compile(r"\b\w+(?:\.\w+)*(?:Error|Exception):"),  # e.g. "sqlite3.OperationalError:"
]

# Paths checked relative to the site root once per scan, not per input point.
_SENSITIVE_PATHS = [
    ".git/config",
    ".env",
    "backup.zip",
    "backup.sql",
    "web.config",
    "phpinfo.php",
]


class InfoDisclosureModule(TestModule):
    name = "info_disclosure"
    owasp_category = "A05:2021 - Security Misconfiguration"

    def __init__(self, client):
        super().__init__(client)
        self._checked_paths = False

    def applies_to(self, input_point) -> bool:
        return input_point.kind in (InputKind.QUERY_PARAM, InputKind.FORM_FIELD, InputKind.API_PARAM)

    def run(self, input_point):
        findings = []
        if input_point.name != "__page__":
            findings.extend(self._check_error_trigger(input_point))
        findings.extend(self._check_server_banner(input_point))
        findings.extend(self._check_sensitive_paths(input_point))
        return findings

    def _check_error_trigger(self, input_point):
        # A value likely to break type conversion / formatting in a naive
        # handler (not a SQLi payload - just an odd value to trip error
        # handling and see if the app leaks a trace back to the client).
        probe_value = "wp_probe_'\"_%s_<>"
        try:
            resp = submit(self.client, input_point, probe_value)
        except Exception:
            return []
        for pattern in _STACK_TRACE_PATTERNS:
            if pattern.search(resp.text):
                return [Finding(
                    module=self.name,
                    title=f"Verbose error output triggered via '{input_point.name}'",
                    severity=Severity.MEDIUM,
                    input_point=input_point,
                    owasp_category=self.owasp_category,
                    description=(
                        "An unusual value in this input point triggered a stack "
                        "trace or interpreter error message in the response, "
                        "revealing internal implementation details."
                    ),
                    remediation=(
                        "Disable debug/verbose error output in production and "
                        "return generic error pages; log full details server-side only."
                    ),
                    evidence=[Evidence(
                        request_summary=input_point.label(),
                        response_summary=f"matched pattern /{pattern.pattern}/",
                        payload=probe_value,
                    )],
                    confidence="firm",
                    cwe="CWE-209",
                )]
        return []

    def _check_server_banner(self, input_point):
        try:
            resp = self.client.get(input_point.url)
        except Exception:
            return []
        server = resp.headers.get("Server", "")
        powered_by = resp.headers.get("X-Powered-By", "")
        # Flag only when a version number is present - the bare product name
        # alone (e.g. "nginx") is far less useful to an attacker than "nginx/1.18.0".
        if re.search(r"\d+\.\d+", server) or re.search(r"\d+\.\d+", powered_by):
            banner = server or powered_by
            return [Finding(
                module=self.name,
                title="Server banner discloses software version",
                severity=Severity.LOW,
                input_point=input_point,
                owasp_category=self.owasp_category,
                description=f"The response advertises a versioned software banner: '{banner}'.",
                remediation="Suppress or generalize the Server/X-Powered-By headers at the web server/framework level.",
                evidence=[Evidence(
                    request_summary=f"GET {input_point.url}",
                    response_summary=f"Server={server!r} X-Powered-By={powered_by!r}",
                )],
                confidence="confirmed",
                cwe="CWE-200",
            )]
        return []

    def _check_sensitive_paths(self, input_point):
        if self._checked_paths:
            return []
        self._checked_paths = True

        findings = []
        base = f"{input_point.origin}/"
        for path in _SENSITIVE_PATHS:
            url = base + path
            try:
                resp = self.client.get(url)
            except Exception:
                continue
            if resp.status_code == 200 and len(resp.text) > 0:
                findings.append(Finding(
                    module=self.name,
                    title=f"Sensitive file exposed: /{path}",
                    severity=Severity.HIGH,
                    input_point=input_point,
                    owasp_category=self.owasp_category,
                    description=f"'{url}' returned HTTP 200, suggesting it is publicly accessible.",
                    remediation="Remove this file from the web root or block it at the web server config level.",
                    evidence=[Evidence(
                        request_summary=f"GET {url}",
                        response_summary=f"status={resp.status_code}, length={len(resp.text)}",
                    )],
                    confidence="tentative",  # verify manually - some apps 200 a custom 404 page
                    cwe="CWE-538",
                ))
        return findings
