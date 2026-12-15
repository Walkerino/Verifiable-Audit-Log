"""Vulnerable Network Diagnostics service intentionally demonstrating CWE-78 (OS Command Injection)."""

import os
import subprocess
from http import HTTPStatus
from urllib.parse import urlparse

from common import BaseDiagHandler, serve


class VulnerableDiagHandler(BaseDiagHandler):
    """HTTP handler invoking /bin/sh with unsanitized user-controlled hostname."""

    mode_label = "VULNERABLE"
    is_patched = False

    def do_GET(self) -> None:
        if self.handle_common_routes():
            return

        if urlparse(self.path).path != "/api/diagnose":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        host = self.get_host_param().strip()
        if not host:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing 'host' parameter"})
            return

        # VULNERABILITY (CWE-78): Shell interpolation with shell=True enables arbitrary command injection
        cmd = f"getent hosts {host}"
        try:
            output = subprocess.check_output(
                cmd,
                shell=True,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=5,
            )
            self.send_json(HTTPStatus.OK, {"host": host, "command": cmd, "output": output.strip()})
        except subprocess.CalledProcessError as exc:
            self.send_json(
                HTTPStatus.BAD_GATEWAY,
                {"host": host, "command": cmd, "returncode": exc.returncode, "output": exc.output.strip()},
            )
        except subprocess.TimeoutExpired:
            self.send_json(HTTPStatus.GATEWAY_TIMEOUT, {"error": "Diagnostic command timed out"})


if __name__ == "__main__":
    serve(VulnerableDiagHandler, int(os.environ.get("PORT", "8301")))
