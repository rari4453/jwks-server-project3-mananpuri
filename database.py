# all the sqlite stuff lives here
# i use ? placeholders everywhere so sql injection cant happen

import sqlite3
import time
from contextlib import closing

from keys import (
    decrypt_pem,
    encrypt_pem,
    generate_private_key,
    serialize_private_key,
)

DB_FILE = "totally_not_my_privateKeys.db"

# one hour in seconds
HOUR = 3600

CREATE_KEYS_SQL = """
CREATE TABLE IF NOT EXISTS keys(
    kid INTEGER PRIMARY KEY AUTOINCREMENT,
    key BLOB NOT NULL,
    exp INTEGER NOT NULL
)
"""

CREATE_USERS_SQL = """
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    email TEXT UNIQUE,
    date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP
)
"""

CREATE_AUTH_LOGS_SQL = """
CREATE TABLE IF NOT EXISTS auth_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_ip TEXT NOT NULL,
    request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    user_id INTEGER,
    FOREIGN KEY(user_id) REFERENCES users(id)
)
"""


def connect(db_path=DB_FILE):
    return sqlite3.connect(db_path)


def init_db(db_path=DB_FILE):
    # make the file and tables if they arent there yet
    with closing(connect(db_path)) as conn:
        conn.execute(CREATE_KEYS_SQL)
        conn.execute(CREATE_USERS_SQL)
        conn.execute(CREATE_AUTH_LOGS_SQL)
        conn.commit()


def insert_key(pem_bytes, exp, db_path=DB_FILE):
    # encrypt the pem first so the plain key never touches the db
    # returns the new kid
    with closing(connect(db_path)) as conn:
        cursor = conn.execute(
            "INSERT INTO keys (key, exp) VALUES (?, ?)",
            (encrypt_pem(pem_bytes), int(exp)),
        )
        conn.commit()
        return cursor.lastrowid


def get_key(expired=False, now=None, db_path=DB_FILE):
    # returns (kid, pem) or None if nothing matches
    if now is None:
        now = int(time.time())
    if expired:
        query = "SELECT kid, key FROM keys WHERE exp <= ? ORDER BY exp DESC LIMIT 1"
    else:
        query = "SELECT kid, key FROM keys WHERE exp > ? ORDER BY exp DESC LIMIT 1"
    with closing(connect(db_path)) as conn:
        row = conn.execute(query, (int(now),)).fetchone()
    if row is None:
        return None
    return row[0], decrypt_pem(row[1])


def get_valid_keys(now=None, db_path=DB_FILE):
    # all the keys that havent expired yet
    if now is None:
        now = int(time.time())
    with closing(connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT kid, key FROM keys WHERE exp > ? ORDER BY kid",
            (int(now),),
        ).fetchall()
    return [(row[0], decrypt_pem(row[1])) for row in rows]


def seed_keys(db_path=DB_FILE, now=None):
    # make sure theres at least one good key and one expired key
    # only adds what is missing so restarts keep old keys
    if now is None:
        now = int(time.time())
    if get_key(expired=False, now=now, db_path=db_path) is None:
        pem = serialize_private_key(generate_private_key())
        insert_key(pem, now + HOUR, db_path)
    if get_key(expired=True, now=now, db_path=db_path) is None:
        pem = serialize_private_key(generate_private_key())
        insert_key(pem, now - HOUR, db_path)


def add_user(username, password_hash, email=None, db_path=DB_FILE):
    # returns the new user id, or None if the username or email is taken
    with closing(connect(db_path)) as conn:
        try:
            cursor = conn.execute(
                "INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)",
                (username, password_hash, email),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            return None
        return cursor.lastrowid


def get_user(username, db_path=DB_FILE):
    # returns (id, password_hash) or None
    with closing(connect(db_path)) as conn:
        row = conn.execute(
            "SELECT id, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    if row is None:
        return None
    return row[0], row[1]


def update_last_login(user_id, db_path=DB_FILE):
    with closing(connect(db_path)) as conn:
        conn.execute(
            "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?",
            (user_id,),
        )
        conn.commit()


def log_auth(request_ip, user_id, db_path=DB_FILE):
    # the timestamp fills itself in with the column default
    with closing(connect(db_path)) as conn:
        conn.execute(
            "INSERT INTO auth_logs (request_ip, user_id) VALUES (?, ?)",
            (request_ip, user_id),
        )
        conn.commit()
