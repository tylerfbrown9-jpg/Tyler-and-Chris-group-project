"""Each test module validated against the known-bad test app (ground truth:
/search is SQLi + reflected XSS vulnerable, /comment+/comments is stored-XSS
and CSRF vulnerable, /go is an open redirect, /set-cookie has no cookie
flags, and the app sends no security headers anywhere)."""

from webprobe.http_client import HttpClient
from webprobe.models import InputKind, InputPoint
from webprobe.modules.cookies import CookieFlagsModule
from webprobe.modules.csrf import CsrfModule
from webprobe.modules.headers import SecurityHeadersModule
from webprobe.modules.info_disclosure import InfoDisclosureModule
from webprobe.modules.open_redirect import OpenRedirectModule
from webprobe.modules.sqli import SqlInjectionModule
from webprobe.modules.xss_reflected import ReflectedXssModule
from webprobe.modules.xss_stored import StoredXssModule
from webprobe.scope import ScopeGuard


def _client():
    return HttpClient(scope=ScopeGuard(["127.0.0.1"]), rate_limit_per_sec=0)


def test_sqli_module_detects_error_based(vuln_app_server):
    point = InputPoint(url=f"{vuln_app_server}/search", kind=InputKind.QUERY_PARAM,
                        name="q", method="GET", sample_value="alice")
    findings = SqlInjectionModule(_client()).run(point)
    assert any(f.module == "sqli" for f in findings)
    assert findings[0].severity.name == "CRITICAL"


def test_reflected_xss_module_detects_search(vuln_app_server):
    point = InputPoint(url=f"{vuln_app_server}/search", kind=InputKind.QUERY_PARAM,
                        name="q", method="GET", sample_value="alice")
    findings = ReflectedXssModule(_client()).run(point)
    assert len(findings) == 1
    assert findings[0].severity.name == "HIGH"


def test_stored_xss_module_detects_comment(vuln_app_server):
    point = InputPoint(url=f"{vuln_app_server}/", kind=InputKind.FORM_FIELD,
                        name="comment", method="POST", action=f"{vuln_app_server}/comment")
    findings = StoredXssModule(_client()).run(point)
    assert len(findings) == 1
    assert findings[0].severity.name == "CRITICAL"


def test_csrf_module_flags_comment_form(vuln_app_server):
    point = InputPoint(url=f"{vuln_app_server}/", kind=InputKind.FORM_FIELD,
                        name="comment", method="POST", action=f"{vuln_app_server}/comment")
    findings = CsrfModule(_client()).run(point)
    assert len(findings) == 1
    assert "csrf" in findings[0].module


def test_open_redirect_module_detects_go(vuln_app_server):
    point = InputPoint(url=f"{vuln_app_server}/go", kind=InputKind.QUERY_PARAM,
                        name="next", method="GET", sample_value="/")
    findings = OpenRedirectModule(_client()).run(point)
    assert len(findings) == 1
    assert findings[0].severity.name == "MEDIUM"


def test_headers_module_flags_missing_headers(vuln_app_server):
    point = InputPoint(url=f"{vuln_app_server}/", kind=InputKind.QUERY_PARAM, name="__page__")
    findings = SecurityHeadersModule(_client()).run(point)
    # The test app sets none of the checked headers, so all four should fire.
    assert len(findings) == 4


def test_cookies_module_flags_missing_flags(vuln_app_server):
    client = _client()
    client.get(f"{vuln_app_server}/set-cookie")
    point = InputPoint(url=f"{vuln_app_server}/set-cookie", kind=InputKind.COOKIE,
                        name="session", method="GET", sample_value="abc123")
    findings = CookieFlagsModule(client).run(point)
    assert len(findings) == 1
    assert "HttpOnly" in findings[0].title or "Secure" in findings[0].title


def test_info_disclosure_detects_sql_error_leak(vuln_app_server):
    # A quote-heavy value breaks the vuln app's string-concatenated query and
    # leaks the sqlite3.OperationalError straight into the response body.
    point = InputPoint(url=f"{vuln_app_server}/search", kind=InputKind.QUERY_PARAM,
                        name="q", method="GET", sample_value="alice")
    findings = InfoDisclosureModule(_client()).run(point)
    assert any("Verbose error" in f.title for f in findings)
