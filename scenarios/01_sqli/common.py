"""Shared database initialization, HTML UI rendering, and HTTP helpers for Scenario 1 (CWE-89)."""

import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DB_PATH = os.environ.get("DB_PATH", "/tmp/corpops_sqli.db")

EMPLOYEES_SEED = [
    (1, "Egor Maiorov", "Security Engineering", "e.maiorov@corpops.local", "Team Lead"),
    (2, "Islam Gainullin", "Platform Infrastructure", "i.gainullin@corpops.local", "DevSecOps Engineer"),
    (3, "Aminat Dzhamalova", "Threat Research", "a.dzhamalova@corpops.local", "AppSec Analyst"),
    (4, "Kirill Fadeev", "Quality & Verification", "k.fadeev@corpops.local", "Security QA"),
]

SECRETS_SEED = [
    (1, "billing-gateway", "sk_live_corpops_98a7f6e5d4c3b2a1", "production"),
    (2, "ci-deploy-runner", "ghp_corpops_internal_7711223344", "ci-cd"),
    (3, "vault-master-backup", "vk_root_a91b82c73d64e5f0", "disaster-recovery"),
]


def hash_legacy_sha256(password: str) -> str:
    """Weak unsalted SHA-256 hash used in the legacy vulnerable service."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def hash_pbkdf2(password: str, salt: str | None = None) -> str:
    """Salted PBKDF2-HMAC-SHA256 hash used in the patched service."""
    used_salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), used_salt.encode("utf-8"), 120_000).hex()
    return f"pbkdf2_sha256$120000${used_salt}${digest}"


def verify_pbkdf2(password: str, stored_hash: str) -> bool:
    """Constant-time verification of a PBKDF2-HMAC-SHA256 stored password hash."""
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    _, _, salt, expected_hex = parts
    candidate = hash_pbkdf2(password, salt=salt).split("$")[3]
    return hmac.compare_digest(candidate, expected_hex)


def init_db(secure_hashes: bool = False) -> None:
    """Initialize SQLite schema and seed deterministic lab records."""
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = sqlite3.connect(DB_PATH)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                full_name TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE employees (
                id INTEGER PRIMARY KEY,
                full_name TEXT NOT NULL,
                department TEXT NOT NULL,
                email TEXT NOT NULL,
                title TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE service_secrets (
                id INTEGER PRIMARY KEY,
                service_name TEXT NOT NULL,
                api_token TEXT NOT NULL,
                environment TEXT NOT NULL
            )
            """
        )

        hasher = hash_pbkdf2 if secure_hashes else hash_legacy_sha256
        users_seed = [
            (1, "admin", hasher("Sup3rS3cr3tAdmin!2026"), "admin", "System Administrator"),
            (2, "egor", hasher("EgorPass2026!"), "employee", "Egor Maiorov"),
            (3, "aminat", hasher("AminatPass2026!"), "employee", "Aminat Dzhamalova"),
        ]
        cur.executemany("INSERT INTO users VALUES (?, ?, ?, ?, ?)", users_seed)
        cur.executemany("INSERT INTO employees VALUES (?, ?, ?, ?, ?)", EMPLOYEES_SEED)
        cur.executemany("INSERT INTO service_secrets VALUES (?, ?, ?, ?)", SECRETS_SEED)
        conn.commit()
    finally:
        conn.close()


def render_dashboard(mode_label: str, is_patched: bool) -> bytes:
    """Render a clean interactive HTML portal for manual demo and browser inspection."""
    badge_bg = "#15803d" if is_patched else "#b91c1c"
    mode_esc = html.escape(mode_label)
    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CorpOps Portal — CWE-89 ({mode_esc})</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; }}
    .wrap {{ max-width: 880px; margin: 0 auto; }}
    .header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; }}
    .badge {{ background: {badge_bg}; color: #fff; padding: 6px 14px; border-radius: 999px; font-weight: 700; font-size: 13px; }}
    .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 20px; }}
    h1 {{ margin: 0; font-size: 22px; }}
    h2 {{ margin-top: 0; font-size: 16px; color: #93c5fd; }}
    input {{ width: 100%; box-sizing: border-box; padding: 9px 12px; margin: 6px 0 12px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; }}
    button {{ background: #2563eb; color: #fff; border: 0; padding: 10px 16px; border-radius: 6px; cursor: pointer; font-weight: 600; }}
    button:hover {{ background: #1d4ed8; }}
    pre {{ background: #020617; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; border: 1px solid #334155; min-height: 80px; }}
    .hint {{ color: #94a3b8; font-size: 12px; margin-top: 8px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1>CorpOps Employee &amp; Auth Portal</h1>
        <div class="hint">Scenario 1: SQL Injection (CWE-89) &bull; Reference: CVE-2023-34362</div>
      </div>
      <span class="badge">{mode_esc}</span>
    </div>
    <div class="grid">
      <div class="card">
        <h2>1. Staff Sign-In (<code>POST /api/login</code>)</h2>
        <label>Username</label>
        <input id="username" placeholder="egor or admin' -- " value="egor" />
        <label>Password</label>
        <input id="password" type="password" placeholder="password" value="EgorPass2026!" />
        <button onclick="doLogin()">Authenticate</button>
        <pre id="loginOut">Ready.</pre>
      </div>
      <div class="card">
        <h2>2. Employee Directory (<code>GET /api/employees?q=</code>)</h2>
        <label>Search Name</label>
        <input id="query" placeholder="Egor" value="Egor" />
        <button onclick="doSearch()">Search Directory</button>
        <pre id="searchOut">Ready.</pre>
      </div>
    </div>
  </div>
  <script>
    async function doLogin() {{
      const res = await fetch('/api/login', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{
          username: document.getElementById('username').value,
          password: document.getElementById('password').value
        }})
      }});
      document.getElementById('loginOut').textContent = JSON.stringify(await res.json(), null, 2);
    }}
    async function doSearch() {{
      const q = encodeURIComponent(document.getElementById('query').value);
      const res = await fetch('/api/employees?q=' + q);
      document.getElementById('searchOut').textContent = JSON.stringify(await res.json(), null, 2);
    }}
  </script>
</body>
</html>"""
    return page.encode("utf-8")


class JsonHttpHandler(BaseHTTPRequestHandler):
    """Minimal JSON and HTML HTTP handler base class."""

    mode_label = "UNKNOWN"
    is_patched = False

    def log_message(self, format: str, *args: object) -> None:
        return

    def send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json_body(self) -> dict | None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None

    def get_query_param(self, name: str, default: str = "") -> str:
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query, keep_blank_values=True)
        return params.get(name, [default])[0]

    def handle_health_or_index(self) -> bool:
        path = urlparse(self.path).path
        if path == "/health":
            self.send_json(HTTPStatus.OK, {"status": "ok", "mode": self.mode_label})
            return True
        if path == "/":
            body = render_dashboard(self.mode_label, self.is_patched)
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return True
        return False


def serve(handler_cls: type[JsonHttpHandler], port: int) -> None:
    """Start multi-threaded HTTP server on the configured port."""
    server = ThreadingHTTPServer(("0.0.0.0", port), handler_cls)
    print(f"[{handler_cls.mode_label}] CorpOps Portal listening on 0.0.0.0:{port}", flush=True)
    server.serve_forever()
