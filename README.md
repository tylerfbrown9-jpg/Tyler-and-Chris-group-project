# Web-Vulnerability-Scanner---IT-359

Team: Tyler Brown & Chris Nkwo
Course: IT 359 — Tools and Techniques in Penetration Testing

## What this is

A Python command-line tool that crawls a target web application, maps its
input points (forms, query parameters, cookies), runs a set of modular
security test checks against them, and produces a severity-rated HTML/JSON
report with remediation guidance. Built and tested only against our own
local lab targets (DVWA, OWASP Juice Shop, and a small vulnerable Flask app
we wrote ourselves).

See [`PLAN.md`](./PLAN.md) for the full phased project plan, repo layout,
division of work, and milestones.

## Quick start

```bash
pip install -r requirements.txt
python -m pytest
python -m tests.vuln_app.app          # local test fixture on 127.0.0.1:5055
python -m webprobe scan -u http://127.0.0.1:5055/ --rate 20 -o reports
```

> **REVIEW-NOTE [fix 3]:** added `--exclude` to this list, and the practice-app section below.

Options: `-m` (pick modules), `--depth`, `--max-pages`, `--rate`, `--allow-host`,
`--exclude`, `-c config.yaml`, `--diff old_report.json`, `--ai`, `--render-js` (JS-heavy/SPA targets,
needs `pip install playwright && playwright install chromium`).

Two more practice apps test behaviour that DVWA and Juice Shop need, without Docker:
one copies DVWA's quirks (login token, logout link, submit buttons), the other answers
every path with the same page, like a single-page app.

```bash
python -m tests.vuln_app.dvwa_like     # 127.0.0.1:5056
python -m webprobe scan -c examples/dvwa_like.yaml -u http://127.0.0.1:5056/index.php
python -m tests.vuln_app.spa_like      # 127.0.0.1:5057
```

## Status

> **REVIEW-NOTE [fixes 1-6]:** the status paragraph below was updated. Full list of what was added: `docs/REVIEW_NOTES.md`.

Core engine, 8 test modules, a JS-rendering crawl mode for SPA targets, report
builder and tests work against the local practice apps, including DVWA-shaped
and single-page-app-shaped ones. Next: real DVWA and Juice Shop runs, results
tables, final report, video. See `PLAN.md`, `docs/lab_setup.md` and
`docs/methodology.md`.

## Scope and ethics

This tool refuses to scan any host that isn't on an explicit allowlist and
is only ever run against local, isolated lab environments we control. See
`docs/` (filled in as the project progresses) for the Rules of Engagement
note.

## Background

This project started as a different proposal (`NetRecon`, a network
reconnaissance tool) before the team settled on a web vulnerability scanner
for the final topic. The original proposal is kept in `docs/` for reference.
