import time

import pytest

from webprobe.http_client import HttpClient
from webprobe.scope import OutOfScopeError, ScopeGuard


def test_request_within_scope_succeeds(vuln_app_server):
    client = HttpClient(scope=ScopeGuard(["127.0.0.1"]), rate_limit_per_sec=0)
    resp = client.get(f"{vuln_app_server}/")
    assert resp.status_code == 200
    assert client.request_count == 1


def test_request_out_of_scope_raises_before_any_network_call():
    client = HttpClient(scope=ScopeGuard(["127.0.0.1"]), rate_limit_per_sec=0)
    with pytest.raises(OutOfScopeError):
        client.get("http://example.invalid/")
    assert client.request_count == 0  # refused before touching the network


def test_rate_limiter_enforces_minimum_interval(vuln_app_server):
    client = HttpClient(scope=ScopeGuard(["127.0.0.1"]), rate_limit_per_sec=2)  # 0.5s min interval
    start = time.monotonic()
    client.get(f"{vuln_app_server}/")
    client.get(f"{vuln_app_server}/")
    elapsed = time.monotonic() - start
    assert elapsed >= 0.4  # allow a little slack for scheduling jitter
