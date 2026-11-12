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
| Missing security headers (CSP, X-Frame-Options, etc.) | each page | Yes | headers |
| Verbose error (leaked exception text) | `/search?q=` | Yes | info_disclosure |
| Versioned Server banner | once per host | Yes | info_disclosure |
| SQL injection in a JavaScript-only API call | `/spa` -> `/api/profile?user=` | Yes, with `--render-js` | sqli |
| Stored XSS through a JSON API | `/spa` -> `/api/feedback` | No (known limitation, see `methodology.md`) | xss_stored |

> **REVIEW-NOTE [fixes 4 and 5]:** the numbers and paragraphs below were updated; the headers/banner rows changed wording and the two API rows were added (the API endpoints came in with `--render-js`).

Plain crawl: 5 pages, 137 requests, 24 findings. With `--render-js`: 5 pages,
140 requests, 25 findings - it adds the SQL injection and verbose error on the
JavaScript-only `/api/profile` call, but doesn't record cookies, so the
cookie-flag finding only appears in the plain crawl. Neither mode reports a
false positive; the one missed item is the API-based stored XSS above. Both
run at `--rate 50`. Full report (`--render-js` run):
`docs/sample_reports/fixture_scan.html` / `.json`. (Each missing-header finding
is reported once per crawled HTML page, which is why the counts are higher
than the number of distinct issue types.)

A second fixture, `tests/vuln_app/dvwa_like.py`, copies the quirks of DVWA
(Low) that a scanner must handle - a login form with a hidden anti-CSRF
token, a Logout link, forms whose submit button must be sent, and a second
"clear" button that must not be. With a login block in the config, a scan of
it finds the SQL injection, both stored-XSS fields, and the missing-CSRF-token
form. (The guestbook also shows each stored value inline in the same response,
so the reflected-XSS module legitimately fires on those fields too.)

A third fixture, `tests/vuln_app/spa_like.py`, answers every path with the same
page (as single-page apps such as Juice Shop do) and exposes one real file,
`/.env`. The sensitive-file check flags `/.env` and nothing else.

Five false positives / misses were found and fixed during development (see
`docs/methodology.md` → "Design decisions worth citing in the report"):
stored-XSS firing on GET parameters; boolean-based SQLi firing on a stateful
POST endpoint; the Server-banner finding repeating once per parameter; the same
parameter being reported once per route it was reached by; and every
sensitive path counting as "exposed" when the site redirects to a login
page or answers every path with the same page.

## Still to do (Phase 5)

- [ ] Same table against DVWA at Low / Medium / High security.
- [ ] Same table against OWASP Juice Shop.
- [ ] Baseline comparison against OWASP ZAP or Nikto on the same targets.
- [ ] Detection rate / false-positive rate computed across all targets.
