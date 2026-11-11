from webprobe.crawler import Crawler
from webprobe.http_client import HttpClient
from webprobe.models import InputKind
from webprobe.scope import ScopeGuard


def _client():
    return HttpClient(scope=ScopeGuard(["127.0.0.1"]), rate_limit_per_sec=0)


def test_crawler_finds_known_pages(vuln_app_server):
    crawler = Crawler(_client(), start_url=f"{vuln_app_server}/", depth=2, max_pages=20)
    pages = crawler.crawl()
    urls = {p.url for p in pages}
    assert f"{vuln_app_server}/" in urls
    assert any("/search" in u for u in urls)


def test_crawler_extracts_form_field(vuln_app_server):
    crawler = Crawler(_client(), start_url=f"{vuln_app_server}/", depth=1, max_pages=10)
    pages = crawler.crawl()
    root = next(p for p in pages if p.url == f"{vuln_app_server}/")
    field_names = {ip.name for ip in root.input_points if ip.kind == InputKind.FORM_FIELD}
    assert "comment" in field_names


def test_crawler_stays_within_max_pages(vuln_app_server):
    crawler = Crawler(_client(), start_url=f"{vuln_app_server}/", depth=5, max_pages=2)
    pages = crawler.crawl()
    assert len(pages) <= 2
