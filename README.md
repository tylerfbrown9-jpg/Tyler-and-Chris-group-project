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

## Status

Planning phase — see `PLAN.md` for the current milestone.

## Scope and ethics

This tool refuses to scan any host that isn't on an explicit allowlist and
is only ever run against local, isolated lab environments we control. See
`docs/` (filled in as the project progresses) for the Rules of Engagement
note.

## Background

This project started as a different proposal (`NetRecon`, a network
reconnaissance tool) before the team settled on a web vulnerability scanner
for the final topic. The original proposal is kept in `docs/` for reference.
