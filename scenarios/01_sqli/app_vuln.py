"""Vulnerable CorpOps Portal intentionally demonstrating CWE-89 (SQL Injection)."""

import os
import sqlite3
from http import HTTPStatus
from urllib.parse import urlparse

from common import DB_PATH, JsonHttpHandler, hash_legacy_sha256, init_db, serve


class VulnerablePortalHandler(JsonHttpHandler):
    """HTTP handler containing raw f-string SQL queries vulnerable to SQLi."""

    mode_label = "VULNERABLE"
    is_patched = False

    def do_GET(self) -> None:
        if self.handle_health_or_index():
            return

        path = urlparse(self.path).path
        if path != "/api/employees":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        q = self.get_query_param("q", "")
        # VULNERABILITY (CWE-89): Direct string interpolation into SQL query
        query = (
            "SELECT id, full_name, department, email "
            f"FROM employees WHERE full_name LIKE '%{q}%' ORDER BY id"
        )
        conn = sqlite3.connect(DB_PATH)
        try:
            rows = conn.execute(query).fetchall()
            results = [
                {"id": r[0], "full_name": r[1], "department": r[2], "email": r[3]}
                for r in rows
            ]
            self.send_json(HTTPStatus.OK, {"count": len(results), "employees": results})
        except sqlite3.Error as exc:
            # Also leaks SQL error details aiding error-based SQLi discovery
            self.send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "Database query error", "detail": str(exc), "query": query},
            )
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
        pw_hash = hash_legacy_sha256(password)

        # VULNERABILITY (CWE-89): Unsanitized username concatenated into SQL query
        query = (
            "SELECT id, username, role, full_name FROM users "
            f"WHERE username = '{username}' AND password_hash = '{pw_hash}'"
        )
        conn = sqlite3.connect(DB_PATH)
        try:
            row = conn.execute(query).fetchone()
            if row:
                self.send_json(
                    HTTPStatus.OK,
                    {
                        "authenticated": True,
                        "user": {
                            "id": row[0],
                            "username": row[1],
                            "role": row[2],
                            "full_name": row[3],
                        },
                    },
                )
            else:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"authenticated": False, "error": "Invalid credentials"})
        except sqlite3.Error as exc:
            self.send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "Database query error", "detail": str(exc), "query": query},
            )
        finally:
            conn.close()


if __name__ == "__main__":
    init_db(secure_hashes=False)
    serve(VulnerablePortalHandler, int(os.environ.get("PORT", "8101")))
