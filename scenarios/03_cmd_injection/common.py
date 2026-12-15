"""Shared UI and HTTP utilities for Scenario 3 (CWE-78 OS Command Injection)."""

import html
import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


def render_dashboard(mode_label: str, is_patched: bool) -> bytes:
    """Render clean HTML dashboard for CorpOps Network Diagnostics."""
    badge_bg = "#15803d" if is_patched else "#b91c1c"
    mode_esc = html.escape(mode_label)
    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CorpOps Diagnostics — CWE-78 ({mode_esc})</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; }}
    .wrap {{ max-width: 880px; margin: 0 auto; }}
    .header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; }}
    .badge {{ background: {badge_bg}; color: #fff; padding: 6px 14px; border-radius: 999px; font-weight: 700; font-size: 13px; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 20px; }}
    h1 {{ margin: 0; font-size: 22px; }}
    h2 {{ margin-top: 0; font-size: 16px; color: #93c5fd; }}
    input {{ width: 72%; padding: 9px 12px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; }}
    button {{ background: #2563eb; color: #fff; border: 0; padding: 10px 16px; border-radius: 6px; cursor: pointer; font-weight: 600; margin-left: 8px; }}
    pre {{ background: #020617; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; border: 1px solid #334155; min-height: 110px; white-space: pre-wrap; }}
    .hint {{ color: #94a3b8; font-size: 12px; margin-top: 8px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1>CorpOps Network Host Diagnostics</h1>
        <div class="hint">Scenario 3: OS Command Injection (CWE-78) &bull; Reference: CVE-2023-6019 / EDB-51914</div>
      </div>
      <span class="badge">{mode_esc}</span>
    </div>
    <div class="card">
      <h2>Host Resolution Utility (<code>GET /api/diagnose?host=</code>)</h2>
      <input id="hostInput" value="localhost" placeholder="localhost or 127.0.0.1" />
      <button onclick="runDiag()">Run Check</button>
      <pre id="diagOut">Ready.</pre>
    </div>
  </div>
  <script>
    async function runDiag() {{
      const host = encodeURIComponent(document.getElementById('hostInput').value);
      const res = await fetch('/api/diagnose?host=' + host);
      document.getElementById('diagOut').textContent = JSON.stringify(await res.json(), null, 2);
    }}
  </script>
</body>
</html>"""
    return page.encode("utf-8")


class BaseDiagHandler(BaseHTTPRequestHandler):
    """Minimal JSON and HTML HTTP handler for Diagnostics service."""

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

    def get_host_param(self) -> str:
        parsed = urlparse(self.path)
        return parse_qs(parsed.query, keep_blank_values=True).get("host", [""])[0]

    def handle_common_routes(self) -> bool:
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


def serve(handler_cls: type[BaseDiagHandler], port: int) -> None:
    """Start multi-threaded HTTP diagnostics server."""
    server = ThreadingHTTPServer(("0.0.0.0", port), handler_cls)
    print(f"[{handler_cls.mode_label}] Network Diagnostics listening on 0.0.0.0:{port}", flush=True)
    server.serve_forever()
