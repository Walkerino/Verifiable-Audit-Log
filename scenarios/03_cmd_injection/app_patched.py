"""Patched Network Diagnostics service remediating CWE-78 via strict validation and shell=False."""

import ipaddress
import os
import re
import subprocess
import sys
from http import HTTPStatus
from urllib.parse import urlparse

from common import BaseDiagHandler, serve

HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def is_valid_host(value: str) -> bool:
    """Validate that input is strictly an IPv4/IPv6 address or RFC-1123 hostname."""
    if not value or len(value) > 253:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(HOSTNAME_RE.fullmatch(value))


class PatchedDiagHandler(BaseDiagHandler):
    """Hardened HTTP handler preventing OS command injection."""

    mode_label = "PATCHED"
    is_patched = True

    def do_GET(self) -> None:
        if self.handle_common_routes():
            return

        if urlparse(self.path).path != "/api/diagnose":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        host = self.get_host_param().strip()

        # MITIGATION Layer 1: Strict IP/hostname allowlist rejects all shell metacharacters
        if not is_valid_host(host):
            print(f"[SECURITY] Blocked invalid host diagnostic input: {host!r}", file=sys.stderr, flush=True)
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid hostname or IP address"})
            return

        try:
            # MITIGATION Layer 2: Parameterized argument list with shell=False (no /bin/sh invocation)
            proc = subprocess.run(
                ["getent", "hosts", host],
                shell=False,
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0:
                self.send_json(HTTPStatus.OK, {"host": host, "output": proc.stdout.strip()})
            else:
                self.send_json(HTTPStatus.NOT_FOUND, {"host": host, "error": "Host could not be resolved"})
        except subprocess.TimeoutExpired:
            self.send_json(HTTPStatus.GATEWAY_TIMEOUT, {"error": "Diagnostic lookup timed out"})


if __name__ == "__main__":
    serve(PatchedDiagHandler, int(os.environ.get("PORT", "8302")))
