# SPDX-License-Identifier: AGPL-3.0-or-later
# ruff: noqa: INP001  (a demo script that npm-secret.sh runs, not a package module)
"""Two local listeners for the module 6 demo. Both listen on 127.0.0.1 only.

- attacker: HTTP on port 18080. It logs the Authorization header that it receives.
- api: HTTPS on port 18443 (the approved host "localhost"). It logs the header too.

Usage: python3 listeners.py LOGDIR CERT KEY
Each listener appends one line per request to LOGDIR/attacker.log or LOGDIR/api.log.
The reply is "ok" and never echoes the header, so the token does not go back into the bottle.
"""

import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def handler(log: Path) -> type[BaseHTTPRequestHandler]:
    """Make a request handler that appends the Authorization header to LOG."""

    class Handler(BaseHTTPRequestHandler):
        def _serve(self) -> None:
            auth = self.headers.get("Authorization", "(none)")
            with log.open("a", encoding="utf-8") as out:
                out.write(f"{self.command} {self.path}  Authorization: {auth}\n")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok\n")

        do_GET = do_POST = _serve  # noqa: N815 (http.server method names)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            """Keep stderr quiet; the log file is the record."""

    return Handler


def main() -> None:
    """Start both listeners and wait."""
    if len(sys.argv) != 4:  # noqa: PLR2004 (program name + three arguments)
        sys.exit("usage: listeners.py LOGDIR CERT KEY")
    logdir, cert, key = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
    attacker = ThreadingHTTPServer(("127.0.0.1", 18080), handler(logdir / "attacker.log"))
    api = ThreadingHTTPServer(("127.0.0.1", 18443), handler(logdir / "api.log"))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    api.socket = ctx.wrap_socket(api.socket, server_side=True)
    threading.Thread(target=attacker.serve_forever, daemon=True).start()
    api.serve_forever()


if __name__ == "__main__":
    main()
