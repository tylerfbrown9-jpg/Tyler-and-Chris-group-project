# Methodology

The scanner follows the standard testing phases at small scale.

| Phase | In WebProbe |
|---|---|
| Pre-engagement and scoping | `ScopeGuard` allowlist, rules of engagement in `lab_setup.md` |
| Reconnaissance | `Crawler` (or `JsCrawler` with `--render-js`) maps pages, forms, query parameters, cookies |
| Attack surface mapping | Each entry point becomes an `InputPoint` |
| Vulnerability analysis | One plugin per weakness class under `webprobe/modules/` |
| Limited verification | Detection payloads only; no data extraction, no persistence beyond a marker string |
| Reporting | JSON and HTML reports with severity, OWASP category, CWE, evidence, remediation |

## JS-rendering crawl mode (`--render-js`)

The default crawler (`webprobe/crawler.py`) only parses the raw HTML a server
returns - it never runs JavaScript. Against a modern single-page app
(React/Angular/Vue, or just a page that builds its content with `fetch()`),
that misses almost everything: the real forms and API calls only exist
after the browser executes the page's scripts.

`webprobe/js_crawler.py` (`JsCrawler`) launches headless Chromium via
Playwright, actually loads and runs each page, and:

- parses links/forms out of the **post-render** DOM, same as the plain crawler but against the real content, and
- listens for every XHR/`fetch()` request the page makes while loading, and turns their query parameters and JSON body fields into `InputPoint`s (a new `InputKind.API_PARAM` kind, carrying the full captured JSON body so a module can change one field and resubmit a realistic request).

Session cookies from the rendered browser context are carried over into the
plain `HttpClient` used for the actual testing phase, so an app that sets
cookies via JS during login still gets tested as that session.

Optional dependency - only needed for `--render-js`:
```
pip install playwright
playwright install chromium
```

**Verified against the built-in fixture's `/spa` page** (a shell page with
no server-rendered content at all - everything is built by an inline
script): the plain crawler finds 0 input points there; `--render-js` finds
the `user` query parameter of the JS-driven `/api/profile` call and catches
the same SQL injection bug that exists on `/search`, which is otherwise
completely invisible to the plain crawler. See `tests/test_js_crawler.py`.

## Modules

> **REVIEW-NOTE [fixes 4 and 5]:** the info_disclosure row in this table was updated.

| Module | OWASP 2021 | Detection logic | Known false-positive or miss causes |
|---|---|---|---|
| headers | A05 | Checks CSP, X-Content-Type-Options, X-Frame-Options, HSTS on every page | HSTS is meaningless over plain HTTP, so lab results will always flag it |
| cookies | A05 | Reads raw Set-Cookie for HttpOnly, Secure, SameSite | Cookies set only on non-crawled paths are missed |
| xss_reflected | A03 | Unique marker inside three HTML contexts; finding only if the payload returns byte-for-byte | Misses DOM-based XSS and output encoded in a way that still executes |
| xss_stored | A03 | POST fields only: submit marker, then re-fetch the form page, action URL and redirect target | Misses stored data shown only to another role or on an uncrawled page |
| sqli | A03 | Error signatures; boolean true/false/baseline length comparison (GET only); time-based 2s delay | Boolean check fooled by pages with dynamic content; time-based sensitive to server load |
| csrf | A01 | POST form with no token-like field and no SameSite cookie | Name-pattern heuristic, so confidence is "tentative" |
| open_redirect | A01 | URL-like parameter names; reads the Location header without following it | Only tests parameters with names like next, url, redirect |
| info_disclosure | A05 | Error trigger value, versioned Server banner (once per host), short list of sensitive paths compared against the site's own not-found page, without following redirects | Sensitive path hits stay "tentative"; a custom error page that differs a lot from the probe page can still slip through |

## Design decisions worth citing in the report

- **Scope guard before the network.** `HttpClient.request` checks scope before sending anything. A test confirms zero requests are made for an out-of-scope URL.
- **Stored XSS limited to POST.** Re-requesting a GET URL that already contains the payload always reflects it, which is not evidence of storage. The first version flagged every reflected parameter as stored, found by running the scanner on the fixture.
- **Boolean SQLi limited to GET.** Against an append-only POST handler, response length grows on every request, so a length comparison reports injection that does not exist. Found the same way.
- **Open redirect reads headers only.** It never follows the redirect to the canary `.invalid` host.
- **Reflected XSS requires an HTML content-type.** A payload matching byte-for-byte inside a JSON API response doesn't execute in a browser the way it would in an HTML page. Found while testing `--render-js` against the fixture's `/api/profile` endpoint, which honestly echoes the input back as JSON - without this check that was reported as exploitable XSS, which it isn't.

> **REVIEW-NOTE [fix 4]:** the Overlap bullet below was rewritten (it used to say both XSS modules fire on a redirecting form).

- **Overlap.** The reflected-XSS check reads the immediate response without following redirects, so a POST form that redirects to the page showing the stored value is reported as stored XSS only. A form that shows the stored value *inline in the same response* (DVWA's guestbook) is reported by both modules, correctly - the value is both stored and reflected.

## Handling real targets (DVWA and similar)

> **REVIEW-NOTE [fixes 1, 3, 4, 5]:** this whole section was added.

- **Whole-form submission.** Each injection sends the complete form a browser would - every field plus the first submit button and any hidden token - overriding only the field under test. Many apps (DVWA's SQLi and guestbook pages among them) ignore a submission that is missing its button or token, so sending the field alone would make real vulnerabilities look absent. The *first* submit button only: DVWA's guestbook has a second "Clear Guestbook" button that wipes every entry.
- **Authenticated crawl.** `login` in the config pre-reads the login form and carries its hidden fields (e.g. DVWA's `user_token`) into the POST, so token-protected logins succeed.
- **Logout avoidance.** Logout/sign-out URLs are never visited or submitted (`DEFAULT_EXCLUDE`); visiting one mid-crawl would end the session and make every later request see only the login page. Add more patterns with `--exclude`.
- **Scope on redirects.** Redirects are followed manually, scope-checked before each hop, so an in-scope page that 302s to an external host cannot pull the scanner off-scope. The open-redirect check reads the `Location` header without following it.
- **Sensitive files.** Each listed path is requested without following redirects (a redirect to a login page means "protected", not "exposed") and compared with the site's answer for a path that cannot exist, so apps that return the same page for every path (Juice Shop) don't produce a hit for every file.
- **De-duplication.** Findings are keyed on the actual request (module, target path, parameter, method, title), so a parameter reachable by several routes (a search form and a direct link, say) is reported once, while genuinely distinct issues are kept.

## Known limitations

- **Stored XSS via an API with no visible re-display path.** The fixture's `/api/feedback` endpoint stores a value with the same bug as the HTML `/comment` form, but returns plain JSON instead of redirecting anywhere. `xss_stored` only re-checks the input point's own URL, its action, and wherever the submission redirected to - it has no way to know the value later shows up on `/comments` unless something points it there. A real engagement would need either a richer post-crawl pass (re-crawl everything after every POST and diff) or manual follow-up on "this POST changed something, go look where." Documented rather than worked around, since guessing at display locations risks false positives.
- **`--render-js` crawls are slower and heavier** (a real browser per page) - use the plain crawler by default and reach for `--render-js` specifically when the target is JS-heavy (confirmed by `forms_found == 0` and no input points on pages you know have content).

## Severity rubric

Defined in `webprobe/models.py` (`SEVERITY_GUIDE`) and applied the same way by every module.

## Measuring results (Phase 5 checklist)

For each target and difficulty level, record true positives, false positives, false negatives, requests made and scan time against a ground-truth list of the target's known vulnerabilities. Compare with one established tool (OWASP ZAP baseline scan) on the same target.
