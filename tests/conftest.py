"""Starts the intentionally-vulnerable test Flask app on a background
thread, bound to 127.0.0.1 only, for the duration of the test session."""

from __future__ import annotations

import socket
import threading
import time

import pytest

from tests.vuln_app.app import app as vuln_flask_app
# REVIEW-NOTE [fix 3/5]: added the two extra practice apps below (DVWA-like and SPA-like).
from tests.vuln_app.dvwa_like import app as dvwa_like_app
from tests.vuln_app.spa_like import app as spa_like_app

TEST_PORT = 5055
TEST_BASE_URL = f"http://127.0.0.1:{TEST_PORT}"
DVWA_LIKE_PORT = 5056
DVWA_LIKE_BASE_URL = f"http://127.0.0.1:{DVWA_LIKE_PORT}"
SPA_LIKE_PORT = 5057
SPA_LIKE_BASE_URL = f"http://127.0.0.1:{SPA_LIKE_PORT}"


def _port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("127.0.0.1", port)) == 0


# REVIEW-NOTE: added _serve() so all three practice apps start the same way (the original
# REVIEW-NOTE: start-up code moved in here unchanged).
def _serve(flask_app, port: int) -> None:
    if _port_open(port):
        return
    thread = threading.Thread(
        target=lambda: flask_app.run(host="127.0.0.1", port=port, use_reloader=False),
        daemon=True,
    )
    thread.start()
    for _ in range(50):
        if _port_open(port):
            return
        time.sleep(0.1)
    raise RuntimeError(f"test app did not start on port {port}")


@pytest.fixture(scope="session", autouse=True)
def vuln_app_server():
    _serve(vuln_flask_app, TEST_PORT)
    yield TEST_BASE_URL


@pytest.fixture(scope="session")
def dvwa_like_server():
    _serve(dvwa_like_app, DVWA_LIKE_PORT)
    yield DVWA_LIKE_BASE_URL


@pytest.fixture(scope="session")
def spa_like_server():
    _serve(spa_like_app, SPA_LIKE_PORT)
    yield SPA_LIKE_BASE_URL
