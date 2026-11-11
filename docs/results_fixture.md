# Results: built-in test fixture

Ground truth for `tests/vuln_app/app.py` (intentionally vulnerable, used only
for scanner development and unit tests — not a stand-in for the real DVWA/
Juice Shop run required by the project).

| Known issue | Location | Detected? | Module |
|---|---|---|---|
| SQL injection (error-based) | `/search?q=` | Yes | sqli |
| Reflected XSS | `/search?q=` | Yes | xss_reflected |
| Stored XSS | `/comment` -> `/comments` | Yes | xss_stored |
| Missing CSRF protection | `/comment` form | Yes | csrf |
| Open redirect | `/go?next=` | Yes | open_redirect |
| Cookie missing HttpOnly/Secure/SameSite | `/set-cookie` | Yes | cookies |
| Missing security headers (CSP, X-Frame-Options, etc.) | every page | Yes | headers |
| Verbose error (leaked exception text) | `/search?q=` | Yes | info_disclosure |
| Versioned Server banner | every page | Yes | info_disclosure |

Scan: 4 pages crawled, 161 requests, 36 findings, 0 false positives, 0 missed
items, run at `--rate 20` in well under a second of actual scan time.
Full report: `docs/sample_reports/fixture_scan.html` / `.json`.

Two false positives were found and fixed during development (see
`docs/methodology.md` → "Design decisions worth citing in the report"):
stored-XSS firing on GET parameters, and boolean-based SQLi firing on a
stateful POST endpoint.

## Still to do (Phase 5)

- [ ] Same table against DVWA at Low / Medium / High security.
- [ ] Same table against OWASP Juice Shop.
- [ ] Baseline comparison against OWASP ZAP or Nikto on the same targets.
- [ ] Detection rate / false-positive rate computed across all targets.
