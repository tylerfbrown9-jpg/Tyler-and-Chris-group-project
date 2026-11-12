"""Information disclosure: verbose error pages, server banners, exposed
backup/config/VCS files, and directory listings."""

from __future__ import annotations

import difflib
import re
import uuid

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


# REVIEW-NOTE [fix 5]: added _same_page() for the sensitive-file check further down.
def _same_page(a: str, b: str, a_path: str = "", b_path: str = "") -> bool:
    """True if two response bodies are (near) identical - e.g. a site that
    answers every unknown path with its home page, or a custom 404 page that
    repeats the requested path back. Each body's own path is blanked out
    before comparing, and content (not just length) is compared, so a small
    real file is never mistaken for a small error page."""
    if a_path:
        a = a.replace(a_path, "")
    if b_path:
        b = b.replace(b_path, "")
    if a == b:
        return True
    return difflib.SequenceMatcher(None, a[:5000], b[:5000]).ratio() >= 0.9


class InfoDisclosureModule(TestModule):
    name = "info_disclosure"
    owasp_category = "A05:2021 - Security Misconfiguration"

    def __init__(self, client):
        super().__init__(client)
        self._checked_paths = False
        # REVIEW-NOTE [fix 4]: added - remembers which hosts already got a banner finding.
        self._banner_seen_origins: set = set()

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

    # REVIEW-NOTE [fix 4]: added the once-per-host check. Before, the banner was reported once per
    # REVIEW-NOTE [fix 4]: parameter (10 identical findings on the fixture).
    def _check_server_banner(self, input_point):
        # The Server banner is a property of the host, not of each input
        # point, so report it once per origin instead of once per parameter.
        if input_point.origin in self._banner_seen_origins:
            return []
        try:
            resp = self.client.get(input_point.url)
        except Exception:
            return []
        self._banner_seen_origins.add(input_point.origin)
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

        # REVIEW-NOTE [fix 5]: added the "not found" probe and allow_redirects=False below. Before,
        # REVIEW-NOTE [fix 5]: a redirect to a login page, or an app that answers every path with the
        # REVIEW-NOTE [fix 5]: same page (Juice Shop), made every listed file look "exposed".
        # Learn how this site answers a path that cannot exist. Single-page
        # apps (Juice Shop) and some frameworks return 200 with the same page
        # for every unknown path; a hit that looks like that page is not a file.
        probe_path = f"webprobe-no-such-page-{uuid.uuid4().hex[:8]}"
        try:
            not_found = self.client.get(base + probe_path, allow_redirects=False)
        except Exception:
            not_found = None

        for path in _SENSITIVE_PATHS:
            url = base + path
            try:
                # Don't follow redirects: "302 -> login page (200)" means the
                # file is protected or missing, not exposed.
                resp = self.client.get(url, allow_redirects=False)
            except Exception:
                continue
            if resp.status_code != 200 or not resp.text:
                continue
            if (not_found is not None and not_found.status_code == 200
                    and _same_page(resp.text, not_found.text, path, probe_path)):
                continue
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
                confidence="tentative",  # still worth a manual look
                cwe="CWE-538",
            ))
        return findings
