"""Patched CorpOps Portal remediating CWE-89 via parameterized queries and strict validation."""

import os
import re
import sqlite3
import sys
from http import HTTPStatus
from urllib.parse import urlparse

from common import DB_PATH, JsonHttpHandler, init_db, serve, verify_pbkdf2

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def escape_like(value: str) -> str:
    """Escape SQL LIKE wildcard characters so user input matches literally."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class PatchedPortalHandler(JsonHttpHandler):
    """Hardened HTTP handler preventing SQL injection and credential leakage."""

    mode_label = "PATCHED"
    is_patched = True

    def do_GET(self) -> None:
        if self.handle_health_or_index():
            return

        path = urlparse(self.path).path
        if path != "/api/employees":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        q = self.get_query_param("q", "").strip()
        if len(q) > 64 or any(ord(ch) < 32 for ch in q):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid search query"})
            return

        safe_pattern = f"%{escape_like(q)}%"
        conn = sqlite3.connect(DB_PATH)
        try:
            # MITIGATION (CWE-89): Parameterized prepared statement binds data separately from SQL AST
            rows = conn.execute(
                "SELECT id, full_name, department, email FROM employees "
                "WHERE full_name LIKE ? ESCAPE '\\' ORDER BY id",
                (safe_pattern,),
            ).fetchall()
            results = [
                {"id": r[0], "full_name": r[1], "department": r[2], "email": r[3]}
                for r in rows
            ]
            self.send_json(HTTPStatus.OK, {"count": len(results), "employees": results})
        except sqlite3.Error:
            # Never expose raw SQL errors or query text to clients
            print("[SECURITY] Unexpected database error in /api/employees", file=sys.stderr, flush=True)
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})
        finally:
            conn.close()

    def do_POST(self) -> None:
        if urlparse(self.path).path != "/api/login":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        data = self.read_json_body()
        if data is None:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
            return

        username = str(data.get("username", ""))
        password = str(data.get("password", ""))

        # Defense-in-depth: strict username allowlist rejects SQL syntax upfront
        if not USERNAME_RE.fullmatch(username) or not (1 <= len(password) <= 128):
            print(f"[SECURITY] Rejected malformed login username attempt", file=sys.stderr, flush=True)
            self.send_json(HTTPStatus.BAD_REQUEST, {"authenticated": False, "error": "Invalid input format"})
            return

        conn = sqlite3.connect(DB_PATH)
        try:
            # MITIGATION (CWE-89): Parameterized query + salted PBKDF2-HMAC-SHA256 verification
            row = conn.execute(
                "SELECT id, username, password_hash, role, full_name FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if row and verify_pbkdf2(password, row[2]):
                self.send_json(
                    HTTPStatus.OK,
                    {
                        "authenticated": True,
                        "user": {
                            "id": row[0],
                            "username": row[1],
                            "role": row[3],
                            "full_name": row[4],
                        },
                    },
                )
            else:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"authenticated": False, "error": "Invalid credentials"})
        except sqlite3.Error:
            self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal server error"})
        finally:
            conn.close()


if __name__ == "__main__":
    init_db(secure_hashes=True)
    serve(PatchedPortalHandler, int(os.environ.get("PORT", "8102")))
