"""Shared UI and HTTP utilities for Scenario 2 (CWE-22 Path Traversal)."""

import html
import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PUBLIC_DIR = os.environ.get("PUBLIC_DIR", "/srv/corpops/public")


def list_public_files() -> list[str]:
    """Return sorted list of regular files inside PUBLIC_DIR."""
    if not os.path.isdir(PUBLIC_DIR):
        return []
    return sorted(
        entry for entry in os.listdir(PUBLIC_DIR)
        if os.path.isfile(os.path.join(PUBLIC_DIR, entry))
    )


def render_dashboard(mode_label: str, is_patched: bool) -> bytes:
    """Render clean HTML dashboard for the CorpOps Document Gateway."""
    badge_bg = "#15803d" if is_patched else "#b91c1c"
    mode_esc = html.escape(mode_label)
    files_list = "".join(
        f'<li><a href="#" onclick="loadDoc(\'{html.escape(f)}\'); return false;">{html.escape(f)}</a> '
        f'(<code>/public/{html.escape(f)}</code>)</li>'
        for f in list_public_files()
    )
    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CorpOps Docs — CWE-22 ({mode_esc})</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; }}
    .wrap {{ max-width: 880px; margin: 0 auto; }}
    .header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; }}
    .badge {{ background: {badge_bg}; color: #fff; padding: 6px 14px; border-radius: 999px; font-weight: 700; font-size: 13px; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 20px; margin-bottom: 20px; }}
    h1 {{ margin: 0; font-size: 22px; }}
    h2 {{ margin-top: 0; font-size: 16px; color: #93c5fd; }}
    input {{ width: 72%; padding: 9px 12px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; }}
    button {{ background: #2563eb; color: #fff; border: 0; padding: 10px 16px; border-radius: 6px; cursor: pointer; font-weight: 600; margin-left: 8px; }}
    pre {{ background: #020617; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; border: 1px solid #334155; min-height: 90px; white-space: pre-wrap; }}
    a {{ color: #60a5fa; }}
    .hint {{ color: #94a3b8; font-size: 12px; margin-top: 8px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1>CorpOps Document Gateway (Nginx + Python Backend)</h1>
        <div class="hint">Scenario 2: Path Traversal (CWE-22) &bull; Reference: CVE-2021-41773 / EDB-50383 &amp; Nginx Off-by-Slash</div>
      </div>
      <span class="badge">{mode_esc}</span>
    </div>
    <div class="card">
      <h2>Available Public Documents</h2>
      <ul>{files_list}</ul>
    </div>
    <div class="card">
      <h2>Document Reader (<code>GET /api/download?file=</code>)</h2>
      <input id="filename" value="handbook.txt" placeholder="handbook.txt" />
      <button onclick="loadDoc(document.getElementById('filename').value)">Fetch File</button>
      <pre id="docOut">Ready.</pre>
    </div>
  </div>
  <script>
    async function loadDoc(name) {{
      document.getElementById('filename').value = name;
      const res = await fetch('/api/download?file=' + encodeURIComponent(name));
      const text = await res.text();
      document.getElementById('docOut').textContent = 'HTTP ' + res.status + '\\n' + text;
    }}
  </script>
</body>
</html>"""
    return page.encode("utf-8")


class BaseDocHandler(BaseHTTPRequestHandler):
    """Base HTTP handler for the Document Gateway backend."""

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

    def send_text(self, status: int, content: str) -> None:
        body = content.encode("utf-8", errors="replace")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def get_file_param(self) -> str:
        parsed = urlparse(self.path)
        return parse_qs(parsed.query, keep_blank_values=True).get("file", [""])[0]

    def handle_common_routes(self) -> bool:
        path = urlparse(self.path).path
        if path == "/health":
            self.send_json(HTTPStatus.OK, {"status": "ok", "mode": self.mode_label})
            return True
        if path == "/api/files":
            self.send_json(HTTPStatus.OK, {"files": list_public_files()})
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


def serve(handler_cls: type[BaseDocHandler], port: int) -> None:
    """Start Document Gateway backend HTTP server."""
    server = ThreadingHTTPServer(("0.0.0.0", port), handler_cls)
    print(f"[{handler_cls.mode_label}] Document backend listening on 0.0.0.0:{port}", flush=True)
    server.serve_forever()
