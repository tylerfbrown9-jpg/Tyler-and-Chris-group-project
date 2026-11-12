# Lab Setup

All testing runs against targets we own, on localhost only. The scanner's
scope guard refuses any other host unless `--allow-host` is passed explicitly.

## Targets

> **REVIEW-NOTE [fixes 3 and 5]:** added the DVWA-like and SPA-like rows to this table.

| Target | Purpose | Start command |
|---|---|---|
| Built-in Flask fixture | Unit and integration tests, known ground truth | `python -m tests.vuln_app.app` (127.0.0.1:5055) |
| DVWA-like fixture | Tests the DVWA-specific handling (login token, logout, submit buttons) without Docker | `python -m tests.vuln_app.dvwa_like` (127.0.0.1:5056) |
| SPA-like fixture | Tests the sensitive-file check against an app that answers every path with the same page | `python -m tests.vuln_app.spa_like` (127.0.0.1:5057) |
| DVWA | Main realistic target, three difficulty levels | `docker run --rm -p 127.0.0.1:8080:80 vulnerables/web-dvwa` |
| OWASP Juice Shop | Second realistic target (modern SPA, harder to crawl) | `docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop` |

Binding to `127.0.0.1` keeps the intentionally vulnerable apps off the network.

## DVWA first-run steps

1. Browse to `http://127.0.0.1:8080/setup.php` and click "Create / Reset Database".
2. Log in with the default DVWA credentials from its documentation.
3. Set the security level at `/security.php` (Low, Medium, High). Run one scan per level.
4. Put the login in a config file so the crawler is authenticated:

```yaml
target: http://127.0.0.1:8080/
login:
  url: http://127.0.0.1:8080/login.php
  data: {username: "<dvwa user>", password: "<dvwa password>", Login: "Login"}
cookies: {security: "low"}
```

> **REVIEW-NOTE [fix 3]:** added the paragraph below.

DVWA's login form carries a hidden `user_token`; the scanner reads it from
the login page automatically, so you don't list it in `data`. Logout links
are skipped by default, so the authenticated session survives the crawl.

Run: `python -m webprobe scan -c dvwa.yaml -u http://127.0.0.1:8080/ --rate 5`

## Reset between runs

DVWA: re-run the setup page reset. Juice Shop: restart the container. The Flask fixture resets its database on start.

## Rules of engagement

- In scope: 127.0.0.1 and localhost only, on the ports above.
- Allowed: crawling, low-volume probe requests, rate limit of 5 req/s by default.
- Forbidden: scanning any other host (including the ISU network), destructive payloads, brute forcing, denial of service.
- Time-based checks use a 2 second delay only.
- Both team members approve this scope before any DVWA or Juice Shop run. Add the date and instructor approval here before submission: ______
