import hashlib
import hmac
import json
import os
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent
USERS_FILE = ROOT / "users.json"
TODOS_FILE = ROOT / "todos.json"
SESSION_COOKIE = "todo_session"
SESSIONS = {}
LOCK = threading.Lock()


def read_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def write_json(path, value):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    temp.replace(path)


def password_digest(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("ascii"), 200000).hex()


def password_ok(password, record):
    try:
        actual = password_digest(password, record["salt"])
        return hmac.compare_digest(actual, record["hash"])
    except (KeyError, TypeError, ValueError):
        return False


def ensure_dev_user():
    users = read_json(USERS_FILE, {})
    password = os.environ.get("DEV_PASSWORD", "")
    if "dev" not in users:
        if len(password) < 8:
            raise RuntimeError("ต้องตั้ง DEV_PASSWORD อย่างน้อย 8 ตัวอักษร")
        users["dev"] = {
            "role": "ADMIN",
            "salt": secrets.token_hex(16),
            "hash": password_digest(password, "")
        }
        users["dev"]["hash"] = password_digest(password, users["dev"]["salt"])
        write_json(USERS_FILE, users)
    else:
        changed = False
        if users["dev"].get("role") != "ADMIN":
            users["dev"]["role"] = "ADMIN"
            changed = True
        if len(password) >= 8:
            salt = users["dev"].get("salt") or secrets.token_hex(16)
            users["dev"]["salt"] = salt
            users["dev"]["hash"] = password_digest(password, salt)
            changed = True
        if changed:
            write_json(USERS_FILE, users)


def session_user(handler):
    cookie = handler.headers.get("Cookie", "")
    token = next((part.strip().split("=", 1)[1] for part in cookie.split(";") if part.strip().startswith(SESSION_COOKIE + "=")), "")
    return SESSIONS.get(token)


class Handler(BaseHTTPRequestHandler):
    server_version = "TodoAuth/1.0"

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args))

    def send_json(self, status, value):
        body = json.dumps(value, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def require_auth(self):
        user = session_user(self)
        if not user:
            self.send_json(401, {"error": "กรุณาเข้าระบบ"})
            return None
        return user

    def origin_ok(self):
        origin = self.headers.get("Origin")
        host = self.headers.get("Host")
        if not origin:
            return True
        parsed = urlsplit(origin)
        return parsed.netloc == host

    def is_https(self):
        return self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip() == "https"

    def send_cookie(self, token):
        secure = "; Secure" if self.is_https() else ""
        self.send_header("Set-Cookie", f"{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400{secure}")

    def do_GET(self):
        if self.path == "/login":
            self.serve_file("login.html", "text/html")
            return
        if self.path == "/register":
            self.serve_file("register.html", "text/html")
            return
        if self.path == "/app":
            if not session_user(self):
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            self.serve_file("app.html", "text/html")
            return
        if self.path == "/":
            self.send_response(302)
            self.send_header("Location", "/app" if session_user(self) else "/login")
            self.end_headers()
            return
        if self.path == "/api/me":
            user = self.require_auth()
            if user:
                self.send_json(200, {"username": user["username"], "role": user["role"]})
            return
        if self.path == "/api/todos":
            user = self.require_auth()
            if user:
                data = read_json(TODOS_FILE, {})
                value = data if user["role"] == "ADMIN" else data.get(user["username"], {})
                self.send_json(200, value)
            return
        self.send_json(404, {"error": "ไม่พบหน้า"})

    def do_POST(self):
        if self.path == "/api/register":
            if not self.origin_ok():
                self.send_json(403, {"error": "Origin ไม่ถูกต้อง"})
                return
            body = self.read_json_body()
            username = str(body.get("username", "")).strip()
            password = str(body.get("password", ""))
            confirm = str(body.get("confirm", ""))
            if not (3 <= len(username) <= 30) or not re.fullmatch(r"[A-Za-z0-9_]+", username):
                self.send_json(400, {"error": "ชื่อผู้ใช้ต้องมี 3-30 ตัวอักษร และใช้ตัวอักษร/ตัวเลข/_"})
                return
            if len(password) < 8:
                self.send_json(400, {"error": "รหัสผ่านต้องอย่างน้อย 8 ตัวอักษร"})
                return
            if password != confirm:
                self.send_json(400, {"error": "รหัสผ่านยืนยันไม่ตรงกัน"})
                return
            with LOCK:
                users = read_json(USERS_FILE, {})
                if username in users:
                    self.send_json(409, {"error": "ชื่อผู้ใช้นี้ถูกใช้แล้ว"})
                    return
                salt = secrets.token_hex(16)
                users[username] = {
                    "role": "USER",
                    "salt": salt,
                    "hash": password_digest(password, salt)
                }
                write_json(USERS_FILE, users)
            self.send_json(201, {"ok": True})
            return
        if self.path == "/api/login":
            if not self.origin_ok():
                self.send_json(403, {"error": "Origin ไม่ถูกต้อง"})
                return
            body = self.read_json_body()
            username = str(body.get("username", "")).strip()
            password = str(body.get("password", ""))
            users = read_json(USERS_FILE, {})
            record = users.get(username)
            if not record or not password_ok(password, record):
                self.send_json(401, {"error": "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง"})
                return
            token = secrets.token_urlsafe(32)
            SESSIONS[token] = {"username": username, "role": record["role"]}
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_cookie(token)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')
            return
        if self.path == "/api/logout":
            cookie = self.headers.get("Cookie", "")
            token = next((part.strip().split("=", 1)[1] for part in cookie.split(";") if part.strip().startswith(SESSION_COOKIE + "=")), "")
            SESSIONS.pop(token, None)
            self.send_response(200)
            secure = "; Secure" if self.is_https() else ""
            self.send_header("Set-Cookie", f"{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure}")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')
            return
        self.send_json(404, {"error": "ไม่พบหน้า"})

    def do_PUT(self):
        if self.path != "/api/todos":
            self.send_json(404, {"error": "ไม่พบหน้า"})
            return
        if not self.origin_ok():
            self.send_json(403, {"error": "Origin ไม่ถูกต้อง"})
            return
        user = self.require_auth()
        if not user:
            return
        if user["role"] == "ADMIN":
            self.send_json(403, {"error": "ผู้ดูแลดูได้อย่างเดียว"})
            return
        value = self.read_json_body()
        with LOCK:
            data = read_json(TODOS_FILE, {})
            data[user["username"]] = value
            write_json(TODOS_FILE, data)
        self.send_json(200, {"ok": True})

    def read_json_body(self):
        try:
            length = min(int(self.headers.get("Content-Length", "0")), 1024 * 1024)
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, json.JSONDecodeError):
            return {}

    def serve_file(self, filename, content_type):
        path = ROOT / filename
        try:
            body = path.read_bytes()
        except FileNotFoundError:
            self.send_json(404, {"error": "ไม่พบไฟล์"})
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    ensure_dev_user()
    port = int(os.environ.get("PORT", "5501"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
