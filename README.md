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

Options: `-m` (pick modules), `--depth`, `--max-pages`, `--rate`, `--allow-host`,
`-c config.yaml`, `--diff old_report.json`, `--ai`, `--render-js` (JS-heavy/SPA targets,
needs `pip install playwright && playwright install chromium`).

## Status

Core engine, 8 test modules, a JS-rendering crawl mode for SPA targets, report
builder and tests work against the local fixture. Next: DVWA and Juice Shop
runs, results tables, final report, video. See `PLAN.md`, `docs/lab_setup.md`
and `docs/methodology.md`.

## Scope and ethics

This tool refuses to scan any host that isn't on an explicit allowlist and
is only ever run against local, isolated lab environments we control. See
`docs/` (filled in as the project progresses) for the Rules of Engagement
note.

## Background

This project started as a different proposal (`NetRecon`, a network
reconnaissance tool) before the team settled on a web vulnerability scanner
for the final topic. The original proposal is kept in `docs/` for reference.
