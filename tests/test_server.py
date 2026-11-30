import json
import sqlite3

import jwt
import pytest

from conftest import call
from server import create_server


def rows(db_path, sql):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def register(server, name="sam", email="sam@example.com"):
    return call(server, "POST", "/register", {"username": name, "email": email})


def test_register_gives_back_a_password(server, db_path):
    status, text = register(server)
    assert status == 201
    assert len(json.loads(text)["password"]) == 36
    assert rows(db_path, "SELECT password_hash FROM users")[0][0].startswith("$argon2")


def test_register_twice_is_a_conflict(server):
    register(server)
    assert register(server)[0] == 409


@pytest.mark.parametrize("body", [
    {},
    {"username": ""},
    {"username": 5},
    {"username": "a", "email": 1},
])
def test_register_bad_input(server, body):
    assert call(server, "POST", "/register", body)[0] == 400


def test_register_not_json(server):
    assert call(server, "POST", "/register", raw="nope")[0] == 400


def test_auth_gives_a_token_that_checks_out(server):
    status, token = call(server, "POST", "/auth")
    assert status == 200
    _, text = call(server, "GET", "/.well-known/jwks.json")
    jwk = json.loads(text)["keys"][0]
    key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(jwk))
    assert jwt.decode(token, key, algorithms=["RS256"])["user"] == "username"


def test_auth_expired_token(server):
    _, token = call(server, "POST", "/auth?expired")
    with pytest.raises(jwt.ExpiredSignatureError):
        jwt.decode(token, options={"verify_signature": False, "verify_exp": True})


def test_auth_with_a_real_user_is_logged(server, db_path):
    password = json.loads(register(server)[1])["password"]
    status, _ = call(server, "POST", "/auth", {"username": "sam", "password": password})
    assert status == 200
    log = rows(db_path, "SELECT request_ip, user_id FROM auth_logs")
    assert len(log) == 1 and log[0][1] == 1
    assert rows(db_path, "SELECT last_login FROM users")[0][0] is not None


@pytest.mark.parametrize("body", [
    {"username": "ghost", "password": "x"},
    {"username": "sam", "password": "wrong"},
    {"username": "sam"},
])
def test_bad_login_is_a_401_and_not_logged(server, db_path, body):
    register(server)
    assert call(server, "POST", "/auth", body)[0] == 401
    assert rows(db_path, "SELECT * FROM auth_logs") == []


def test_rate_limit(server, db_path):
    codes = [call(server, "POST", "/auth")[0] for _ in range(14)]
    assert codes[:10] == [200] * 10
    assert set(codes[10:]) == {429}
    # only the ones that worked got logged
    assert len(rows(db_path, "SELECT * FROM auth_logs")) == 10


def test_auth_500_when_there_is_no_key(server, db_path):
    conn = sqlite3.connect(db_path)
    conn.execute("DELETE FROM keys")
    conn.commit()
    conn.close()
    assert call(server, "POST", "/auth")[0] == 500


def test_jwks_only_has_valid_keys(server):
    status, text = call(server, "GET", "/.well-known/jwks.json")
    assert status == 200
    assert len(json.loads(text)["keys"]) == 1


def test_other_routes_and_methods_are_405(server):
    assert call(server, "GET", "/auth")[0] == 405
    assert call(server, "POST", "/nope")[0] == 405
    for method in ("PUT", "PATCH", "DELETE", "HEAD"):
        assert call(server, method, "/auth")[0] == 405


def test_server_wont_start_without_the_secret(monkeypatch, db_path):
    monkeypatch.delenv("NOT_MY_KEY")
    with pytest.raises(RuntimeError):
        create_server("localhost", 0, db_path)
