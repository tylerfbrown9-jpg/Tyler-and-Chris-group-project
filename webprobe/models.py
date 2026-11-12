"""Core data structures shared across the scanner."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional
from urllib.parse import urlsplit


class Severity(Enum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name

    def __lt__(self, other: "Severity") -> bool:
        return self.value < other.value


# One consistent scoring rubric, used by every module instead of each
# module inventing its own severity call.
SEVERITY_GUIDE = {
    Severity.CRITICAL: "Likely full compromise or data exfiltration (e.g. confirmed SQL injection, stored XSS reachable by other users).",
    Severity.HIGH: "Significant security impact with a clear exploitation path (e.g. reflected XSS, missing CSRF protection on a state-changing form).",
    Severity.MEDIUM: "Weakens defenses or leaks information useful to an attacker (e.g. missing security headers, verbose error messages).",
    Severity.LOW: "Minor hardening gap with limited standalone impact (e.g. missing cookie flag on a non-sensitive cookie).",
    Severity.INFO: "Observation with no direct security impact, kept for completeness.",
}


class InputKind(Enum):
    QUERY_PARAM = "query_param"
    FORM_FIELD = "form_field"
    COOKIE = "cookie"
    HEADER = "header"
    API_PARAM = "api_param"  # a field in a JSON body captured from an XHR/fetch call


@dataclass(frozen=True)
class InputPoint:
    """One place an attacker-controlled value can enter the application."""

    url: str                     # page the input point was found on
    kind: InputKind
    name: str                    # parameter / field / cookie / header name
    method: str = "GET"          # GET or POST, relevant for form fields
    action: Optional[str] = None  # form submission target, if different from url
    sample_value: str = ""       # original value observed, used as a baseline
    json_body: Optional[dict] = None  # for API_PARAM: the full captured JSON body,
                                       # so a module can copy it and override one field
    # REVIEW-NOTE [fix 3]: added form_fields so the whole form travels with each field.
    # For form fields: every (name, default value) pair a browser would send
    # with this form, including the first submit button. Many apps (DVWA among
    # them) ignore a submission unless the button and the other fields are
    # present.
    form_fields: tuple[tuple[str, str], ...] = ()

    @property
    def origin(self) -> str:
        parts = urlsplit(self.action or self.url)
        return f"{parts.scheme}://{parts.netloc}"

    def label(self) -> str:
        return f"{self.method} {self.action or self.url} [{self.kind.value}={self.name}]"


@dataclass
class Evidence:
    """A single piece of proof backing a finding."""

    request_summary: str
    response_summary: str
    payload: Optional[str] = None
    extra: dict = field(default_factory=dict)


@dataclass
class Finding:
    module: str                  # which test module produced this
    title: str
    severity: Severity
    input_point: InputPoint
    owasp_category: str          # e.g. "A03:2021 - Injection"
    description: str
    remediation: str
    evidence: list[Evidence] = field(default_factory=list)
    confidence: str = "firm"     # "tentative" | "firm" | "confirmed"
    cwe: Optional[str] = None
    ai_explanation: Optional[str] = None  # filled in by ai_triage.py, optional

    def fingerprint(self) -> tuple:
        """Identity used for scan-to-scan diffing: ignores timestamps/evidence text."""
        return (
            self.module,
            self.input_point.url,
            self.input_point.kind.value,
            self.input_point.name,
            self.input_point.method,
        )


@dataclass
class PageRecord:
    """A crawled page and what was found on it."""

    url: str
    status_code: int
    forms_found: int = 0
    input_points: list[InputPoint] = field(default_factory=list)
    links_found: list[str] = field(default_factory=list)
    # REVIEW-NOTE [fix 4]: added final_url and duplicate_of. Before, /go?next=/ (which redirects
    # REVIEW-NOTE [fix 4]: to "/") was recorded as a second copy of the home page and tested twice.
    final_url: str = ""          # where the request ended up after redirects
    # Set when this URL redirected to a page that was already crawled. Only
    # the URL's own query parameters are kept; the page content is not
    # recorded (or tested) a second time.
    duplicate_of: Optional[str] = None


@dataclass
class ScanResult:
    target: str
    pages: list[PageRecord] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    started_at: str = ""
    finished_at: str = ""
    requests_made: int = 0

    def findings_by_severity(self) -> dict[Severity, int]:
        counts = {s: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity] += 1
        return counts
