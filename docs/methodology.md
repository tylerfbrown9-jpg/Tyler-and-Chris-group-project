# Methodology

The scanner follows the standard testing phases at small scale.

| Phase | In WebProbe |
|---|---|
| Pre-engagement and scoping | `ScopeGuard` allowlist, rules of engagement in `lab_setup.md` |
| Reconnaissance | `Crawler` maps pages, forms, query parameters, cookies |
| Attack surface mapping | Each entry point becomes an `InputPoint` |
| Vulnerability analysis | One plugin per weakness class under `webprobe/modules/` |
| Limited verification | Detection payloads only; no data extraction, no persistence beyond a marker string |
| Reporting | JSON and HTML reports with severity, OWASP category, CWE, evidence, remediation |

## Modules

| Module | OWASP 2021 | Detection logic | Known false-positive or miss causes |
|---|---|---|---|
| headers | A05 | Checks CSP, X-Content-Type-Options, X-Frame-Options, HSTS on every page | HSTS is meaningless over plain HTTP, so lab results will always flag it |
| cookies | A05 | Reads raw Set-Cookie for HttpOnly, Secure, SameSite | Cookies set only on non-crawled paths are missed |
| xss_reflected | A03 | Unique marker inside three HTML contexts; finding only if the payload returns byte-for-byte | Misses DOM-based XSS and output encoded in a way that still executes |
| xss_stored | A03 | POST fields only: submit marker, then re-fetch the form page, action URL and redirect target | Misses stored data shown only to another role or on an uncrawled page |
| sqli | A03 | Error signatures; boolean true/false/baseline length comparison (GET only); time-based 2s delay | Boolean check fooled by pages with dynamic content; time-based sensitive to server load |
| csrf | A01 | POST form with no token-like field and no SameSite cookie | Name-pattern heuristic, so confidence is "tentative" |
| open_redirect | A01 | URL-like parameter names; reads the Location header without following it | Only tests parameters with names like next, url, redirect |
| info_disclosure | A05 | Error trigger value, versioned Server banner, short list of sensitive paths | Sensitive path hits are "tentative" because some apps return 200 for every path |

## Design decisions worth citing in the report

- **Scope guard before the network.** `HttpClient.request` checks scope before sending anything. A test confirms zero requests are made for an out-of-scope URL.
- **Stored XSS limited to POST.** Re-requesting a GET URL that already contains the payload always reflects it, which is not evidence of storage. The first version flagged every reflected parameter as stored, found by running the scanner on the fixture.
- **Boolean SQLi limited to GET.** Against an append-only POST handler, response length grows on every request, so a length comparison reports injection that does not exist. Found the same way.
- **Open redirect reads headers only.** It never follows the redirect to the canary `.invalid` host.
- **Overlap.** A POST form that redirects to the page showing the stored value is reported by both xss_reflected and xss_stored, because the client follows the redirect. Treat as one root cause when counting results.

## Severity rubric

Defined in `webprobe/models.py` (`SEVERITY_GUIDE`) and applied the same way by every module.

## Measuring results (Phase 5 checklist)

For each target and difficulty level, record true positives, false positives, false negatives, requests made and scan time against a ground-truth list of the target's known vulnerabilities. Compare with one established tool (OWASP ZAP baseline scan) on the same target.
