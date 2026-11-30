import json
import threading
from http.client import HTTPConnection

import pytest

import passwords
from server import create_server


@pytest.fixture(autouse=True)
def secret_and_fast_hashing(monkeypatch):
    # fake secret for the tests and a small argon2 memory so they run fast
    monkeypatch.setenv("NOT_MY_KEY", "test-secret-for-the-suite")
    monkeypatch.setattr(passwords, "MEMORY_COST", 1024)


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "test.db")


@pytest.fixture
def server(db_path):
    httpd = create_server("localhost", 0, db_path)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def call(httpd, method, path, body=None, raw=None):
    # tiny helper, returns (status, text)
    conn = HTTPConnection("localhost", httpd.server_address[1])
    data = raw if raw is not None else (json.dumps(body) if body is not None else None)
    conn.request(method, path, body=data)
    resp = conn.getresponse()
    text = resp.read().decode("utf-8")
    conn.close()
    return resp.status, text
