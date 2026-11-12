# REVIEW-NOTE: whole file added - tests for fixes 1-6. See docs/REVIEW_NOTES.md.
"""Tests for scope handling on redirects, report escaping, DVWA-style form and
login handling, de-duplication, sensitive-file checks and AI triage."""

import pytest

from webprobe.config import ScanConfig
from webprobe.crawler import Crawler
from webprobe.engine import ScanEngine
from webprobe.http_client import HttpClient
from webprobe.models import (Evidence, Finding, InputKind, InputPoint,
                             ScanResult, Severity)
from webprobe.modules.info_disclosure import InfoDisclosureModule
from webprobe.modules.sqli import SqlInjectionModule
from webprobe.modules.xss_stored import StoredXssModule
from webprobe.report.builder import write_html_report
from webprobe.scope import OutOfScopeError, ScopeGuard


def _client(hosts=("127.0.0.1",), **kw):
    return HttpClient(scope=ScopeGuard(list(hosts)), rate_limit_per_sec=0, **kw)


# REVIEW-NOTE [fix 1]: tests below were added for fix 1.
# --- Redirects stay inside the allowed scope --------------------------------

def test_redirect_to_out_of_scope_host_is_blocked(vuln_app_server):
    # /go?next=<url> issues a redirect to <url>. Pointing it off-scope must
    # raise before any request reaches the other host.
    client = _client()
    with pytest.raises(OutOfScopeError):
        client.get(f"{vuln_app_server}/go?next=http://not-allowed.test/secret")
    # the blocked redirect is recorded as an error, not a successful hop
    assert client.request_log[-1].error and "redirect blocked" in client.request_log[-1].error


def test_in_scope_redirect_still_followed(vuln_app_server):
    client = _client()
    resp = client.get(f"{vuln_app_server}/go?next=/")   # redirects to in-scope "/"
    assert resp.status_code == 200


# REVIEW-NOTE [fix 2]: tests below were added for fix 2.
# --- The HTML report escapes attacker-controlled text ------------------------

def test_html_report_escapes_payloads(tmp_path):
    point = InputPoint(url="http://127.0.0.1/x", kind=InputKind.QUERY_PARAM, name="q")
    finding = Finding(
        module="xss_reflected", title="Reflected XSS in 'q'", severity=Severity.HIGH,
        input_point=point, owasp_category="A03:2021 - Injection",
        description="payload <script>alert(1)</script> reflected",
        remediation="encode output",
        evidence=[Evidence(request_summary="GET /x", response_summary="reflected",
                           payload="<script>alert('pwn')</script>")],
    )
    result = ScanResult(target="http://127.0.0.1/", findings=[finding])
    path = write_html_report(result, str(tmp_path), "r.html")
    html = open(path).read()
    assert "<script>alert('pwn')</script>" not in html   # not live markup
    assert "&lt;script&gt;" in html                       # shown as escaped text


# REVIEW-NOTE [fix 3]: tests below were added for fix 3.
# --- Whole forms are submitted, so DVWA-style pages are detected -------------

def test_crawler_captures_full_form_fields(dvwa_like_server):
    # Log in first (the app redirects everything else to /login.php).
    config = ScanConfig(target=f"{dvwa_like_server}/vulnerabilities/sqli/",
                        login={"url": f"{dvwa_like_server}/login.php",
                               "data": {"username": "admin", "password": "password", "Login": "Login"}})
    engine = ScanEngine(config)
    engine._login_if_configured()
    crawler = Crawler(engine.client, start_url=f"{dvwa_like_server}/vulnerabilities/sqli/",
                      depth=0, max_pages=5)
    pages = crawler.crawl()
    id_point = next(p for page in pages for p in page.input_points
                    if p.kind == InputKind.FORM_FIELD and p.name == "id")
    names = dict(id_point.form_fields)
    assert "Submit" in names          # the submit button travels with the field
    assert "id" in names


def test_sqli_detected_on_dvwa_style_form(dvwa_like_server):
    config = ScanConfig(target=f"{dvwa_like_server}/",
                        login={"url": f"{dvwa_like_server}/login.php",
                               "data": {"username": "admin", "password": "password", "Login": "Login"}})
    engine = ScanEngine(config)
    engine._login_if_configured()
    # Without the submit button in form_fields, DVWA's page ignores the request.
    point = InputPoint(url=f"{dvwa_like_server}/vulnerabilities/sqli/", kind=InputKind.FORM_FIELD,
                       name="id", method="GET", action=f"{dvwa_like_server}/vulnerabilities/sqli/",
                       form_fields=(("id", ""), ("Submit", "Submit")))
    findings = SqlInjectionModule(engine.client).run(point)
    assert findings and findings[0].severity.name == "CRITICAL"


def test_stored_xss_detected_on_dvwa_guestbook(dvwa_like_server):
    config = ScanConfig(target=f"{dvwa_like_server}/",
                        login={"url": f"{dvwa_like_server}/login.php",
                               "data": {"username": "admin", "password": "password", "Login": "Login"}})
    engine = ScanEngine(config)
    engine._login_if_configured()
    point = InputPoint(url=f"{dvwa_like_server}/vulnerabilities/xss_s/", kind=InputKind.FORM_FIELD,
                       name="mtxMessage", method="POST", action=f"{dvwa_like_server}/vulnerabilities/xss_s/",
                       form_fields=(("txtName", "x"), ("mtxMessage", ""), ("btnSign", "Sign Guestbook")))
    findings = StoredXssModule(engine.client).run(point)
    assert findings and findings[0].severity.name == "CRITICAL"


# REVIEW-NOTE [fix 3]: tests below were added for fix 3.
# --- Logout links are never visited ------------------------------------------

def test_logout_is_excluded():
    crawler = Crawler(_client(), start_url="http://127.0.0.1/", exclude=[])
    assert crawler.is_excluded("http://127.0.0.1/logout.php")
    assert crawler.is_excluded("http://127.0.0.1/account/sign-out")
    assert not crawler.is_excluded("http://127.0.0.1/vulnerabilities/sqli/")


def test_login_survives_full_crawl(dvwa_like_server):
    # If the crawler visits /logout.php, later pages fall back to the login
    # screen. Confirm an authenticated page is still reachable after crawling.
    config = ScanConfig(
        target=f"{dvwa_like_server}/index.php", depth=3, max_pages=30,
        login={"url": f"{dvwa_like_server}/login.php",
               "data": {"username": "admin", "password": "password", "Login": "Login"}},
    )
    result = ScanEngine(config).run()
    crawled = {p.final_url or p.url for p in result.pages}
    assert any("/vulnerabilities/sqli/" in u for u in crawled)
    assert not any("logout" in u for u in crawled)


# REVIEW-NOTE [fix 4]: tests below were added for fix 4.
# --- No duplicate findings from redirects or repeated routes -----------------

def test_redirect_page_marked_duplicate(vuln_app_server):
    crawler = Crawler(_client(), start_url=f"{vuln_app_server}/", depth=2, max_pages=30)
    pages = crawler.crawl()
    # /go?next=/ redirects to "/", already crawled -> recorded as duplicate.
    go_pages = [p for p in pages if "/go" in p.url]
    assert go_pages and all(p.duplicate_of for p in go_pages)
    # "/" is only recorded once as a real (non-duplicate) page.
    real_root = [p for p in pages if (p.final_url or p.url) == f"{vuln_app_server}/" and not p.duplicate_of]
    assert len(real_root) == 1


def test_same_param_via_two_routes_reported_once(vuln_app_server):
    # 'q' is reachable both as the search form on "/" and the /search?q= link.
    # It is one SQL-injectable parameter and should be reported once.
    result = ScanEngine(ScanConfig(target=f"{vuln_app_server}/", depth=2, max_pages=30)).run()
    sqli_q = [f for f in result.findings if f.module == "sqli" and f.input_point.name == "q"]
    assert len(sqli_q) == 1


def test_server_banner_reported_once_per_host(vuln_app_server):
    result = ScanEngine(ScanConfig(target=f"{vuln_app_server}/", depth=2, max_pages=30)).run()
    banner = [f for f in result.findings if f.title.startswith("Server banner")]
    assert len(banner) <= 1


def test_no_reflected_and_stored_on_same_post_field(vuln_app_server):
    result = ScanEngine(ScanConfig(target=f"{vuln_app_server}/", depth=2, max_pages=30)).run()
    by_field = {}
    for f in result.findings:
        if f.module in ("xss_reflected", "xss_stored") and f.input_point.method == "POST":
            by_field.setdefault(f.input_point.name, set()).add(f.module)
    for field, modules in by_field.items():
        assert modules != {"xss_reflected", "xss_stored"}, f"both fired on {field}"


# REVIEW-NOTE [fix 6]: tests below were added for fix 6.
# --- AI triage caches results and never crashes the scan ---------------------

def test_ai_triage_without_key_is_noop(monkeypatch):
    from webprobe import ai_triage
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    point = InputPoint(url="http://127.0.0.1/x", kind=InputKind.QUERY_PARAM, name="q")
    f = Finding(module="headers", title="t", severity=Severity.LOW, input_point=point,
                owasp_category="A05", description="d", remediation="r")
    assert ai_triage.triage_findings([f]) == 0
    assert f.ai_explanation is None


def test_ai_triage_caches_between_runs(monkeypatch, tmp_path):
    from webprobe import ai_triage

    calls = {"n": 0}

    class FakeMessages:
        def create(self, **kwargs):
            calls["n"] += 1
            class R:
                content = [type("B", (), {"text": "explained"})()]
            return R()

    class FakeAnthropic:
        def __init__(self, *a, **k): self.messages = FakeMessages()

    fake_mod = type("M", (), {"Anthropic": FakeAnthropic})
    monkeypatch.setitem(__import__("sys").modules, "anthropic", fake_mod)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    monkeypatch.setattr(ai_triage, "CACHE_PATH", tmp_path / "cache.json")

    point = InputPoint(url="http://127.0.0.1/x", kind=InputKind.QUERY_PARAM, name="q")
    make = lambda: Finding(module="sqli", title="SQLi in q", severity=Severity.CRITICAL,
                           input_point=point, owasp_category="A03", description="same", remediation="r")

    ai_triage.triage_findings([make()])
    ai_triage.triage_findings([make()])   # identical finding -> served from cache
    assert calls["n"] == 1


# REVIEW-NOTE [fix 5]: tests below were added for fix 5.
# --- Sensitive-file check: no false alarms from redirects or catch-all pages --

def _sensitive_titles(client, base_url):
    point = InputPoint(url=f"{base_url}/", kind=InputKind.QUERY_PARAM, name="__page__")
    return sorted(f.title for f in InfoDisclosureModule(client)._check_sensitive_paths(point))


def test_sensitive_paths_ignore_login_redirects(dvwa_like_server):
    # Not logged in: every path redirects to the login page (which loads fine).
    # That means "protected", not "exposed", so nothing should be flagged.
    assert _sensitive_titles(_client(), dvwa_like_server) == []


def test_sensitive_paths_ignore_catch_all_pages(spa_like_server):
    # The app returns the same page for every unknown path; only the one
    # file that really exists (/.env) should be flagged.
    assert _sensitive_titles(_client(), spa_like_server) == ["Sensitive file exposed: /.env"]


def test_custom_404_that_echoes_path_counts_as_not_found():
    from webprobe.modules.info_disclosure import _same_page
    probe = "webprobe-no-such-page-1a2b3c4d"
    assert _same_page("<h1>Not found: /backup.zip</h1><p>Sorry.</p>",
                      f"<h1>Not found: /{probe}</h1><p>Sorry.</p>", "backup.zip", probe)
    assert not _same_page("DB_PASSWORD=x\nAPI_KEY=y\n",
                          "<html><body><div id='app'>Loading...</div></body></html>", ".env", probe)


# REVIEW-NOTE [fixes 1 and 3]: tests below were added for the --render-js crawler.
# --- Headless-browser crawler (--render-js): scope and logout handling -------

def _chromium_or_skip():
    pytest.importorskip("playwright")
    from playwright.sync_api import sync_playwright
    try:
        with sync_playwright() as p:
            p.chromium.launch(headless=True).close()
    except Exception as exc:  # browser binary not installed
        pytest.skip(f"headless Chromium not available: {exc}")


def test_js_crawler_blocks_out_of_scope_requests(spa_like_server):
    _chromium_or_skip()
    import http.server
    import threading
    from webprobe.js_crawler import JsCrawler

    hits = []

    class Recorder(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.2", 5058), Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        JsCrawler(scope=ScopeGuard(["127.0.0.1"]), start_url=f"{spa_like_server}/external",
                  depth=0, max_pages=1).crawl()
    finally:
        server.shutdown()
    assert hits == []   # the image and the fetch() to 127.0.0.2 never left the browser


def test_js_crawl_stays_logged_in_and_finds_dvwa_sqli(dvwa_like_server):
    _chromium_or_skip()
    config = ScanConfig(
        target=f"{dvwa_like_server}/index.php", depth=2, max_pages=20, render_js=True,
        login={"url": f"{dvwa_like_server}/login.php",
               "data": {"username": "admin", "password": "password", "Login": "Login"}},
    )
    result = ScanEngine(config).run()
    assert not any("logout" in p.url for p in result.pages)
    assert any(f.module == "sqli" and f.input_point.name == "id" for f in result.findings)


def test_js_crawler_marks_redirect_duplicates(vuln_app_server):
    _chromium_or_skip()
    from webprobe.js_crawler import JsCrawler
    pages, _ = JsCrawler(scope=ScopeGuard(["127.0.0.1"]), start_url=f"{vuln_app_server}/",
                         depth=1, max_pages=20).crawl()
    go = [p for p in pages if "/go" in p.url]
    assert go and all(p.duplicate_of for p in go)   # /go?next=/ lands on "/" again
