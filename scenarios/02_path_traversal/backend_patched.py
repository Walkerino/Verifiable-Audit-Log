"""Patched Document Gateway backend remediating CWE-22 via canonical path enforcement."""

import os
import re
import sys
from http import HTTPStatus
from pathlib import Path
from urllib.parse import urlparse

from common import PUBLIC_DIR, BaseDocHandler, serve

SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
BASE_DIR = Path(PUBLIC_DIR).resolve()


class PatchedDocHandler(BaseDocHandler):
    """Hardened Document Gateway handler enforcing strict filename and root-boundary checks."""

    mode_label = "PATCHED"
    is_patched = True

    def do_GET(self) -> None:
        if self.handle_common_routes():
            return

        if urlparse(self.path).path != "/api/download":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        filename = self.get_file_param()

        # MITIGATION Layer 1: Reject path separators, null bytes, and leading dots
        if not SAFE_FILENAME_RE.fullmatch(filename) or ".." in filename:
            print(f"[SECURITY] Blocked invalid filename traversal attempt: {filename!r}", file=sys.stderr, flush=True)
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Access denied: invalid filename"})
            return

        # MITIGATION Layer 2: Canonicalize path (resolving symlinks and '..') and verify root containment
        candidate = (BASE_DIR / filename).resolve()
        if not candidate.is_relative_to(BASE_DIR) or not candidate.is_file():
            print(f"[SECURITY] Blocked out-of-bounds path access: {candidate}", file=sys.stderr, flush=True)
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "Access denied"})
            return

        try:
            self.send_text(HTTPStatus.OK, candidate.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Document not found"})


if __name__ == "__main__":
    serve(PatchedDocHandler, int(os.environ.get("PORT", "5000")))
