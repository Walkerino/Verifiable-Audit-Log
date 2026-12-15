"""Vulnerable Document Gateway backend demonstrating CWE-22 (Path Traversal)."""

import os
from http import HTTPStatus
from urllib.parse import urlparse

from common import PUBLIC_DIR, BaseDocHandler, serve


class VulnerableDocHandler(BaseDocHandler):
    """HTTP handler performing naive path concatenation without canonical validation."""

    mode_label = "VULNERABLE"
    is_patched = False

    def do_GET(self) -> None:
        if self.handle_common_routes():
            return

        if urlparse(self.path).path != "/api/download":
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        filename = self.get_file_param()
        if not filename:
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing 'file' parameter"})
            return

        # VULNERABILITY (CWE-22): Naive os.path.join allows '../' and absolute path overrides!
        target_path = os.path.join(PUBLIC_DIR, filename)
        try:
            with open(target_path, "r", encoding="utf-8", errors="replace") as fh:
                self.send_text(HTTPStatus.OK, fh.read())
        except OSError as exc:
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "File read error", "detail": str(exc)})


if __name__ == "__main__":
    serve(VulnerableDocHandler, int(os.environ.get("PORT", "5000")))
