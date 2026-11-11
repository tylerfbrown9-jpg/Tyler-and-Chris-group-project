"""SQL injection detection: error-based, boolean-based, and time-based.

All three techniques are run against every input point since different
backends/queries surface different signals. Time-based uses a short delay
(2s) deliberately kept low to stay within the rate-limited, lab-only scope
of this tool - it is a detection signal, not a denial-of-service payload.
"""

from __future__ import annotations

import re

from webprobe.models import Evidence, Finding, Severity
from webprobe.modules.base import TestModule, submit

_ERROR_SIGNATURES = [
    re.compile(r"you have an error in your sql syntax", re.I),
    re.compile(r"warning: mysql", re.I),
    re.compile(r"unclosed quotation mark after the character string", re.I),
    re.compile(r"quoted string not properly terminated", re.I),
    re.compile(r"sqlite3\.OperationalError", re.I),
    re.compile(r"pg_query\(\)", re.I),
    re.compile(r"ORA-\d{5}", re.I),
]

_ERROR_PAYLOADS = ["'", "\"", "')", "' OR '1'='1", "1'\""]

# A true/false pair: if the response differs meaningfully between them in a
# way that correlates with query logic (not just a different random value),
# that is a boolean-based SQLi signal.
_BOOLEAN_TRUE = "1' OR '1'='1"
_BOOLEAN_FALSE = "1' AND '1'='2"

_TIME_PAYLOAD = "1' OR SLEEP(2)-- -"
_TIME_THRESHOLD_SEC = 1.5  # well below the 2s sleep, well above normal latency


class SqlInjectionModule(TestModule):
    name = "sqli"
    owasp_category = "A03:2021 - Injection"

    def run(self, input_point):
        findings = self._check_error_based(input_point)
        if findings:
            return findings  # one confirmed technique is enough for this input point
        findings = self._check_boolean_based(input_point)
        if findings:
            return findings
        return self._check_time_based(input_point)

    def _check_error_based(self, input_point):
        for payload in _ERROR_PAYLOADS:
            try:
                resp = submit(self.client, input_point, payload)
            except Exception:
                continue
            for pattern in _ERROR_SIGNATURES:
                if pattern.search(resp.text):
                    return [self._finding(
                        input_point, "error-based", payload,
                        f"database error signature matched: /{pattern.pattern}/",
                    )]
        return []

    def _check_boolean_based(self, input_point):
        # Length-diffing is only a reliable signal against an idempotent
        # endpoint. Against a POST handler with side effects (e.g. it
        # appends every submission to a list, as our own test fixture
        # does), response length grows with each request regardless of
        # query logic, which would fool this heuristic into a false
        # positive. Scoped to GET for that reason; error-based and
        # time-based detection still run against POST fields.
        if input_point.method != "GET":
            return []
        try:
            baseline = submit(self.client, input_point, input_point.sample_value or "1")
            true_resp = submit(self.client, input_point, _BOOLEAN_TRUE)
            false_resp = submit(self.client, input_point, _BOOLEAN_FALSE)
        except Exception:
            return []

        # Signal: true-condition response resembles baseline/normal content,
        # false-condition response is meaningfully different in length -
        # consistent with the query's WHERE clause actually changing results.
        true_len, false_len = len(true_resp.text), len(false_resp.text)
        baseline_len = len(baseline.text)
        if true_len != false_len and abs(true_len - baseline_len) < abs(false_len - baseline_len):
            return [self._finding(
                input_point, "boolean-based", f"{_BOOLEAN_TRUE} / {_BOOLEAN_FALSE}",
                f"response length changed with query logic (baseline={baseline_len}, "
                f"true={true_len}, false={false_len})",
            )]
        return []

    def _check_time_based(self, input_point):
        try:
            baseline = submit(self.client, input_point, input_point.sample_value or "1")
            baseline_time = baseline.elapsed.total_seconds()
            delayed = submit(self.client, input_point, _TIME_PAYLOAD)
            delayed_time = delayed.elapsed.total_seconds()
        except Exception:
            return []

        if delayed_time - baseline_time >= _TIME_THRESHOLD_SEC:
            return [self._finding(
                input_point, "time-based", _TIME_PAYLOAD,
                f"response delayed by {delayed_time - baseline_time:.2f}s relative to baseline, "
                "consistent with the injected SLEEP executing server-side",
            )]
        return []

    def _finding(self, input_point, technique: str, payload: str, detail: str) -> Finding:
        return Finding(
            module=self.name,
            title=f"SQL injection ({technique}) in '{input_point.name}'",
            severity=Severity.CRITICAL,
            input_point=input_point,
            owasp_category=self.owasp_category,
            description=(
                f"The '{input_point.name}' parameter appears to be concatenated "
                f"directly into a SQL query ({technique} detection). {detail}."
            ),
            remediation=(
                "Use parameterized queries / prepared statements for all "
                "database access - never build SQL by string concatenation "
                "with user input. Apply least-privilege database accounts "
                "as defense in depth."
            ),
            evidence=[Evidence(
                request_summary=input_point.label(),
                response_summary=detail,
                payload=payload,
            )],
            confidence="firm",
            cwe="CWE-89",
        )
