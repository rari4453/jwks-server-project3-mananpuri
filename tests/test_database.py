import sqlite3

import database
import keys


def raw(db_path, sql):
    conn = sqlite3.connect(db_path)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def test_tables_get_created(db_path):
    database.init_db(db_path)
    names = {r[0] for r in raw(db_path, "SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"keys", "users", "auth_logs"} <= names


def test_keys_are_encrypted_in_the_file(db_path):
    database.init_db(db_path)
    database.seed_keys(db_path)
    blobs = raw(db_path, "SELECT key FROM keys")
    assert len(blobs) == 2
    for (blob,) in blobs:
        assert b"PRIVATE KEY" not in bytes(blob)


def test_get_key_decrypts_back_to_a_real_key(db_path):
    database.init_db(db_path)
    database.seed_keys(db_path)
    kid, pem = database.get_key(expired=False, db_path=db_path)
    assert keys.deserialize_private_key(pem) is not None
    assert kid >= 1


def test_seed_only_adds_missing_keys(db_path):
    database.init_db(db_path)
    database.seed_keys(db_path)
    database.seed_keys(db_path)
    assert len(raw(db_path, "SELECT * FROM keys")) == 2


def test_valid_keys_skip_expired(db_path):
    database.init_db(db_path)
    database.seed_keys(db_path)
    assert len(database.get_valid_keys(db_path=db_path)) == 1


def test_get_key_none_when_empty(db_path):
    database.init_db(db_path)
    assert database.get_key(db_path=db_path) is None


def test_add_user_and_duplicates(db_path):
    database.init_db(db_path)
    assert database.add_user("sam", "hash", "s@x.com", db_path) == 1
    assert database.add_user("sam", "hash", "other@x.com", db_path) is None
    assert database.add_user("pat", "hash", "s@x.com", db_path) is None
    assert database.get_user("sam", db_path) == (1, "hash")
    assert database.get_user("nobody", db_path) is None


def test_log_and_last_login(db_path):
    database.init_db(db_path)
    user_id = database.add_user("sam", "hash", None, db_path)
    database.log_auth("127.0.0.1", user_id, db_path)
    database.update_last_login(user_id, db_path)
    log = raw(db_path, "SELECT request_ip, request_timestamp, user_id FROM auth_logs")
    assert log[0][0] == "127.0.0.1" and log[0][1] is not None and log[0][2] == user_id
    assert raw(db_path, "SELECT last_login FROM users")[0][0] is not None
