# the http server, handles /register, /auth and the jwks endpoint

import datetime
import json
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import jwt

import database
import passwords
from keys import deserialize_private_key, get_aes_key, private_key_to_jwk
from ratelimit import RateLimiter

# the project says 10 requests per second on /auth
AUTH_LIMIT = 10


def make_handler(db_path):
    # handler class that knows which db file to use
    # the limiter lives here so every server gets its own count
    limiter = RateLimiter(limit=AUTH_LIMIT, window=1.0)

    class JWKSHandler(BaseHTTPRequestHandler):
        def _send_status(self, code):
            self.send_response(code)
            self.end_headers()

        def _send_json(self, code, data):
            self.send_response(code)
            self.send_header("Content-type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(data).encode("utf-8"))

        def _read_json(self):
            # always read the whole body, returns a dict or None if its not json
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length > 0 else b""
            try:
                data = json.loads(raw) if raw else {}
            except ValueError:
                return None
            return data if isinstance(data, dict) else None

        # methods we dont support
        def do_PUT(self):
            self._send_status(405)

        def do_PATCH(self):
            self._send_status(405)

        def do_DELETE(self):
            self._send_status(405)

        def do_HEAD(self):
            self._send_status(405)

        def do_POST(self):
            parsed = urlparse(self.path)
            if parsed.path == "/register":
                self._register()
            elif parsed.path == "/auth":
                self._auth(parsed)
            else:
                self._send_status(405)

        def _register(self):
            body = self._read_json()
            if body is None:
                self._send_status(400)
                return
            username = body.get("username")
            email = body.get("email")
            if not isinstance(username, str) or not username.strip():
                self._send_status(400)
                return
            if email is not None and not isinstance(email, str):
                self._send_status(400)
                return

            # the user doesnt pick a password, we make one for them
            password = str(uuid.uuid4())
            user_id = database.add_user(
                username.strip(),
                passwords.hash_password(password),
                email,
                db_path,
            )
            if user_id is None:
                # username or email already used
                self._send_status(409)
                return
            self._send_json(201, {"password": password})

        def _auth(self, parsed):
            body = self._read_json() or {}

            # check the rate limit before doing anything else
            # over the limit gets a 429 and doesnt get logged
            ip = self.client_address[0]
            if not limiter.allow(ip):
                self._send_status(429)
                return

            # no username means we just hand out a token like project 2
            username = body.get("username")
            user_id = None
            if username is not None:
                user = database.get_user(username, db_path)
                password = body.get("password")
                if user is None or not isinstance(password, str):
                    self._send_status(401)
                    return
                if not passwords.check_password(user[1], password):
                    self._send_status(401)
                    return
                user_id = user[0]

            # keep_blank_values so ?expired with no value still works
            params = parse_qs(parsed.query, keep_blank_values=True)
            want_expired = "expired" in params

            row = database.get_key(expired=want_expired, db_path=db_path)
            if row is None:
                self._send_status(500)
                return

            kid, pem = row
            now = datetime.datetime.now(datetime.timezone.utc)
            hour = datetime.timedelta(hours=1)
            if want_expired:
                exp = now - hour
            else:
                exp = now + hour

            payload = {"user": username or "username", "exp": exp}
            token = jwt.encode(
                payload,
                deserialize_private_key(pem),
                algorithm="RS256",
                headers={"kid": str(kid)},
            )

            # only requests that worked make it into the log
            database.log_auth(ip, user_id, db_path)
            if user_id is not None:
                database.update_last_login(user_id, db_path)

            self.send_response(200)
            self.end_headers()
            self.wfile.write(token.encode("utf-8"))

        def do_GET(self):
            if self.path != "/.well-known/jwks.json":
                self._send_status(405)
                return
            # only the keys that havent expired
            keys = []
            for kid, pem in database.get_valid_keys(db_path=db_path):
                keys.append(private_key_to_jwk(kid, deserialize_private_key(pem)))
            self._send_json(200, {"keys": keys})

        def log_message(self, format, *args):
            # no logging so the console stays clean
            pass

    return JWKSHandler


def create_server(host="localhost", port=8080, db_path=database.DB_FILE):
    # fail early if the aes secret is missing
    get_aes_key()
    # set up the db, add keys, then return the server
    database.init_db(db_path)
    database.seed_keys(db_path)
    return HTTPServer((host, port), make_handler(db_path))
