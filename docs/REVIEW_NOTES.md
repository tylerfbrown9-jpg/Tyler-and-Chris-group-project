# Review notes: fixes to WebProbe (November 2026)

This file lists everything added or changed in this round so it can be
reviewed. It is based on the latest `main`, including Tyler's report redesign,
Windows UTF-8 fix and `--render-js` crawler. Every change in the code and docs
is also marked where it happens:

- in Python and YAML files, by comment lines starting with `# REVIEW-NOTE`
- in Markdown files, by lines starting with `> **REVIEW-NOTE`

**To remove all of these notes before presenting**, run from the repo root:

```bash
python scripts/remove_review_notes.py --dry-run   # shows what would be removed
python scripts/remove_review_notes.py             # removes them
python -m pytest                                  # confirm everything still passes
```

That deletes every note line, this file, and the script itself. Only comment
lines are removed, so the code behaves exactly the same afterwards. The git
history still records what was changed and when.

---

## The six fixes

### Fix 1: requests could leave the allowed scope (safety)
**Problem:** the scope guard checked only the first URL. If an allowed page
redirected to another host, `requests` followed it automatically. In
`--render-js` mode the browser also loaded anything a page asked for (other
hosts' images, scripts, `fetch()` calls).
**Change:**
- `webprobe/http_client.py` follows redirects itself and checks the scope
  before every hop. A redirect to an unapproved host raises `OutOfScopeError`
  and is never requested.
- `webprobe/js_crawler.py` routes every browser request through the scope
  guard and blocks anything outside it.
- `open_redirect.py` uses the shared `submit()` with `allow_redirects=False`
  (its own copy of the submit code was removed).

### Fix 2: HTML reports ran the attack code inside them (safety)
**Problem:** the template's autoescaping was off by accident
(`select_autoescape(["html"])` doesn't match `report.html.j2`), so XSS
payloads in the evidence became live `<script>` tags when a report opened.
This was still true with the redesigned report.
**Change:** `webprobe/report/builder.py` always escapes. The sample report in
`docs/sample_reports/` was regenerated and contains no live scripts.

### Fix 3: DVWA-style pages scanned as "clean"
**Problems:** (a) `submit()` sent only the field under test, but DVWA ignores
a request without its Submit button and other fields. (b) Login didn't send
DVWA's hidden `user_token`, so it failed silently. (c) Both crawlers followed
the Logout link and lost the session. (d) The JS crawler used relative form
actions (`action="login.php"`) as-is, so those requests went nowhere.
(Sending GET forms to the form's action URL, a related bug, was already
fixed on `main` in the `--render-js` commit.)
**Changes:**
- `models.py`: `InputPoint.form_fields` holds the whole form.
- `crawler.py`: `_read_form()` captures every field plus the *first* submit
  button only (DVWA's second button, "Clear Guestbook", deletes all entries).
- `modules/base.py`: `submit()` sends the whole form; the JSON-API branch is
  unchanged apart from passing request options through.
- `engine.py`: login pre-reads hidden fields from the login form, and warns
  if the login looks like it failed.
- `config.py`, `crawler.py`, `js_crawler.py`, `__main__.py`: logout/sign-out
  URLs are always skipped (`DEFAULT_EXCLUDE`); `--exclude` adds more patterns.
- `js_crawler.py`: resolves relative form actions and reuses `_read_form()`.
- New practice app `tests/vuln_app/dvwa_like.py` copies these DVWA quirks, and
  `examples/dvwa_like.yaml` is a ready config for it.

### Fix 4: inflated finding counts
**Problems:** the Server banner was reported once per parameter; a stored-XSS
field was also reported as reflected XSS; `/go?next=/` was recorded as a second
copy of the home page (in both crawlers); and `q` was reported once for each
route that reached it.
**Changes:** banner once per host (`info_disclosure.py`); reflected XSS reads
the immediate response only (`xss_reflected.py`); redirected duplicates are
marked and not re-tested (`models.py`, `crawler.py`, `js_crawler.py`,
`engine.py`); a final de-duplication step keyed on the actual request
(`engine.py`).

### Fix 5: false "Sensitive file exposed" alarms
**Problem:** every listed path (`/.env`, `/backup.zip`, ...) counted as exposed
whenever the site redirected to a login page or answered every path with the
same page, as Juice Shop does.
**Change:** `info_disclosure.py` doesn't follow redirects for these checks and
compares each hit with the site's answer for a path that can't exist. New
practice app `tests/vuln_app/spa_like.py` tests this.

### Fix 6: the `--ai` option did nothing
**Problem:** it requested a model that doesn't exist (`claude-sonnet-5-5`),
hid the error, and left the AI section blank. The cache in `PLAN.md` was
never built.
**Change:** `ai_triage.py` uses `claude-sonnet-5` by default (override with
the `WEBPROBE_AI_MODEL` environment variable), logs failures clearly, and
caches answers in `~/.cache/webprobe/ai_triage.json`.

---

## Evidence

"Before" is the latest `main` (commit 51d9369); "after" is this branch.

| Check | Before | After |
|---|---|---|
| Tests | 21 | 41 (all pass) |
| Findings, plain scan of the main practice app | 47 (many repeats) | 24 (same real issues, no repeats) |
| Findings, `--render-js` scan of the same app | 40 | 25 (still finds the SQL injection hidden behind the JS-only API) |
| Real vulnerabilities found on the DVWA-like app | 0 | SQL injection, stored XSS in both guestbook fields, missing CSRF token |
| Same, with `--render-js` | login fails (no token sent), and with a working session the crawl follows Logout; no SQL injection found | stays logged in, finds the SQL injection |
| False "sensitive file" alarms on the DVWA-like app (logged out) | 6 | 0 |
| SPA-like app: files flagged | all 6 listed paths | only `/.env` (the real one) |
| Live scripts when opening the sample report | 1 | 0 |
| Redirect from an allowed host to an unapproved host | followed | blocked before sending |
| `--render-js` page that loads an image and `fetch()` from another host | browser contacts that host | both blocked |

New tests are in `tests/test_fixes.py`. Most of them check a fixed problem; a
few (such as "a redirect within the allowed hosts is still followed") check that
normal behaviour didn't break. The `--render-js` tests skip automatically when
Playwright's browser isn't installed.

## How to review

1. Read this file, then open the pull request's **Files changed** tab. Search
   for `REVIEW-NOTE` to jump between changes.
2. Run `python -m pytest`. It should show 41 passed. Without Playwright and
   its browser installed, the `--render-js` tests are skipped instead.
3. Run the practice scans in the README and open the HTML reports.

## Not covered yet

- These fixes were tested against practice apps that copy DVWA's and Juice
  Shop's behaviour, not against real DVWA or Juice Shop. The real runs
  (PLAN.md Phase 5) are still to do.
- Not changed, but worth knowing: `--render-js` doesn't record cookies as
  input points, so the cookie-flag check only runs in a plain crawl; and
  stored XSS through a JSON API is still missed (already listed in
  `methodology.md` under Known limitations).
- `--ai` needs an Anthropic API key and a model your account can use.
