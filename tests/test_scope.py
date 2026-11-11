import pytest

from webprobe.scope import OutOfScopeError, ScopeGuard


def test_in_scope_host_passes():
    guard = ScopeGuard(["127.0.0.1", "localhost"])
    guard.check("http://127.0.0.1:5055/search?q=1")  # should not raise


def test_out_of_scope_host_raises():
    guard = ScopeGuard(["127.0.0.1"])
    with pytest.raises(OutOfScopeError):
        guard.check("http://evil-external-host.example/")


def test_empty_allowlist_rejected():
    with pytest.raises(ValueError):
        ScopeGuard([])


def test_host_matching_is_case_insensitive():
    guard = ScopeGuard(["LOCALHOST"])
    guard.check("http://localhost/anything")
