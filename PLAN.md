# IT 359 Project Plan: Custom Web Vulnerability Scanner

Team: Tyler Brown, Chris Nkwo
Topic: Project Idea #2 — Custom Web Vulnerability Scanner
Stack: Python 3 (requests, BeautifulSoup, Jinja2)
Grading: 150 points total, mapped to phases below

## 0. Decisions to lock in first

| Item | Decision |
|---|---|
| Tool name | WebProbe (placeholder — rename freely) |
| Language | Python 3.11+, stdlib plus `requests`, `beautifulsoup4`, `jinja2`, `pytest` |
| Lab targets | DVWA (primary), OWASP Juice Shop (secondary), a small intentionally-buggy Flask app we write ourselves for unit tests |
| Lab setup | Docker containers bound to 127.0.0.1 only |
| Scope rule | Scanner refuses any host not on an explicit allowlist (default: localhost only) |
| AI element | Optional LLM triage step that explains findings in plain language and drafts remediation text; tool works fully without it |
| Open question | Confirm due date and the course's policy on AI-assisted code/report with the instructor |

## 1. What the tool does

1. Crawl a target starting from one URL, follow same-origin links, record pages, forms, query parameters, cookies.
2. Build an attack-surface map: each input point (GET param, POST field, cookie, header) becomes a record.
3. Run test modules (plugins) against each input point, each covering one class of web weakness commonly covered in the OWASP Top 10 and standard web security testing guides (injection flaws, scripting flaws, session/cookie misconfiguration, cross-site request handling, security headers, redirect handling, and information disclosure).
4. Analyze responses by diffing baseline vs. test responses (status, length, timing, DOM) to flag anomalies.
5. Generate a report (JSON + single-file HTML) with severity ratings, evidence, and remediation notes.

## 2. Repo layout

```
IT-359-Project--Tyler-and-Chris/
  README.md
  PLAN.md
  requirements.txt
  webprobe/
    __main__.py        # CLI entry (argparse)
    config.py          # defaults, config loader
    scope.py           # allowlist guard
    http_client.py     # session wrapper: rate limit, timeout, logging
    crawler.py         # BFS crawler, form/param extraction
    models.py          # InputPoint, Finding, Severity dataclasses
    analyzer.py        # baseline vs response diffing
    modules/
      base.py          # abstract TestModule interface
      (one file per test category)
    ai_triage.py        # optional LLM explain/remediate step
    report/
      builder.py
      templates/report.html.j2
  tests/
    vuln_app/app.py     # our own small vulnerable Flask app
    test_*.py
  docs/
    methodology.md
    lab_setup.md
    screenshots/
    sample_reports/
  evidence/             # raw logs from lab runs
```

## 3. Phased plan

### Phase 1 — Lab and authorization (Realistic Scenario, 20 pts)
- Install Docker; run DVWA and Juice Shop bound to localhost only.
- Write `docs/lab_setup.md`: diagram, versions, ports, screenshot of each target running.
- Write a short Rules of Engagement note: in-scope hosts, allowed techniques, forbidden actions (no destructive payloads, no scanning outside the lab, rate limiting), dated and noted as instructor-approved.
- Record a reset/snapshot step for each target so runs are repeatable.

### Phase 2 — Core engine (Programming, 32 pts)
- `models.py`, `scope.py`, `http_client.py` (default rate limit, timeout, retry, request log).
- `crawler.py`: breadth-first crawl, depth/page limits, same-origin only, form/parameter extraction, login support for authenticated crawling.
- `modules/base.py`: a small plugin interface (`name`, `category`, `run(input_point, client) -> list[Finding]`) so new test modules can be added without touching the core — this is the "modular design" the project page calls out as a sophistication bonus.
- CLI: `webprobe scan -u URL --modules <list> --depth N --rate N --out DIR --config FILE`.
- Unit tests for the crawler and scope guard against the team's own Flask test app.

### Phase 3 — Test modules (Pen Testing Focus 32 pts, Technical Depth 13 pts)
Build and validate one module at a time against DVWA and the team's Flask app, in roughly this order:
1. Security header and cookie-flag checks (no payloads, fast wins)
2. Reflected scripting-flaw detection
3. Injection flaw detection (progressing from simple error-based signatures to more indirect signals)
4. Cross-site request handling checks (missing tokens/SameSite on state-changing forms)
5. Open redirect and information-disclosure checks (stack traces, banners, exposed backup/config files)
6. Stored/persisted variant of the scripting-flaw check
7. Stretch modules, time permitting

For every module, document in `docs/methodology.md`: what it tests, how it decides a finding is real, known causes of false positives, and how severity is assigned.

### Phase 4 — Reporting and extras (Documentation 26 pts, Innovation)
- `report/builder.py`: HTML report with a summary chart (findings by severity), a findings table, and a detail view per finding (location, evidence snippet, reproduction steps, remediation, and a mapping to the relevant OWASP Top 10 category).
- A simple, documented severity-scoring rubric applied consistently across modules.
- Scan-to-scan diff (new / fixed / unchanged) from the JSON output.
- Optional `ai_triage.py`: sends only the finding record (never target secrets or raw credentials) to an LLM for a plain-language explanation and a draft remediation; off by default, enabled with a flag, cached so repeat runs don't re-call it.

### Phase 5 — Testing and results (Vulnerability Discovery 10 pts, Tool description 3c)
- Build a ground-truth list of the known issues in each lab target.
- Run the scanner against DVWA at each of its difficulty settings, Juice Shop, and the Flask app.
- Record true positives, false positives, false negatives, scan duration, and request count; compute detection and false-positive rates.
- Compare results against one established baseline tool run on the same target, to put the numbers in context.
- Capture evidence that testing stayed safe: rate-limit logs, a screenshot of the scanner refusing an out-of-scope host, confirmation no data was altered or destroyed.
- Save raw logs under `evidence/` and screenshots under `docs/screenshots/`.

### Phase 6 — Report (Documentation 26 pts)
Follow the required structure from the course guidelines:
1. Executive summary (non-technical, about half a page)
2. Motivation / problem description — realistic scenario (e.g., an internal web app being checked before launch) and authorization
3. Tool description: functionality, the AI element, testing/performance results, full documentation as an appendix
4. Reflection — lessons learned
5. References (OWASP Top 10, OWASP testing guide, relevant standards, tool docs)
6. Appendices — usage guide, code structure overview, a sample report, the Rules of Engagement note

Structure the methodology section around the standard testing phases: pre-engagement/scoping, reconnaissance (crawl), mapping the attack surface, vulnerability testing (the modules), limited proof-of-concept only (no real exploitation beyond confirming a finding), and reporting.

### Phase 7 — Video (Presentation, 22 pts)
5–8 minutes, both teammates speaking. Suggested outline:
| Time | Content |
|---|---|
| 0:00–0:45 | Problem, scope, authorization |
| 0:45–2:00 | Architecture and module design |
| 2:00–5:00 | Live demo: scan the lab target, walk through the report |
| 5:00–6:30 | Results and comparison to the baseline tool |
| 6:30–7:30 | Lessons learned, limitations, ethics |

## 4. Suggested division of work

Building on the hand-off pattern from the team's earlier NetRecon proposal (one agreed interchange format so each half can be built and tested independently):

| Chris | Tyler |
|---|---|
| Lab setup, Rules of Engagement note | Crawler, HTTP client, scope guard |
| A subset of test modules | The remaining test modules |
| Ground-truth tables, baseline-tool comparison | Report builder, AI triage step, CLI |
| README, shared integration testing | README, shared integration testing |

Adjust freely — the important part is one clean interface (e.g., the `Finding`/`InputPoint` data model) so both halves plug together without constant coordination.

## 5. Milestones (adjust to the actual due date)

| Week | Goal |
|---|---|
| 1 | Lab running, repo set up, data model and CLI skeleton agreed |
| 2 | Crawler working end to end against DVWA; scope guard and rate limiting in place |
| 3 | First 3–4 test modules working and unit-tested |
| 4 | Remaining modules; report builder producing HTML output |
| 5 | Full test run against all lab targets; ground-truth comparison; AI triage step |
| 6 | Report written, video recorded, final polish and submission |

## 6. Open items to confirm with the instructor or between teammates
- Exact due date and whether the project points breakdown in the rubric PDF is final for this term.
- Whether DVWA + Juice Shop + a custom Flask app satisfies "realistic scenario," or whether a different target is preferred.
- How much AI-generated code/report content is acceptable to disclose, and where (the Technology Use / AI element section is a natural place).
