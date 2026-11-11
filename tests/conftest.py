"""Starts the intentionally-vulnerable test Flask app on a background
thread, bound to 127.0.0.1 only, for the duration of the test session."""

from __future__ import annotations

import socket
import threading
import time

import pytest

from tests.vuln_app.app import app as vuln_flask_app

TEST_PORT = 5055
TEST_BASE_URL = f"http://127.0.0.1:{TEST_PORT}"


def _port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("127.0.0.1", port)) == 0


@pytest.fixture(scope="session", autouse=True)
def vuln_app_server():
    if not _port_open(TEST_PORT):
        thread = threading.Thread(
            target=lambda: vuln_flask_app.run(host="127.0.0.1", port=TEST_PORT, use_reloader=False),
            daemon=True,
        )
        thread.start()
        for _ in range(50):
            if _port_open(TEST_PORT):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("test Flask app did not start in time")
    yield TEST_BASE_URL
