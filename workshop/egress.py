#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Egress for the agent bottle: an allow-list proxy outside, a bridge inside.

The bottle has an empty network namespace. The only way out is a Unix socket that
agent.sh binds into the bottle.

    egress.py serve SOCKET ALLOW_FILE LOG_FILE   # outside: HTTPS CONNECT proxy
    egress.py bridge PORT SOCKET                 # inside: 127.0.0.1:PORT -> SOCKET

The proxy accepts only CONNECT to port 443 of a host in ALLOW_FILE. It resolves DNS
outside the bottle, so the bottle sends no DNS query. It logs each decision, never data.
"""

from __future__ import annotations

import contextlib
import socket
import sys
import threading
import time
from pathlib import Path

MAX_HEADER = 16384
REQUEST_LINE_PARTS = 3
SERVE_ARGS = 4
BRIDGE_ARGS = 3


def load_allow(path: Path) -> list[str]:
    """Return the allowed host patterns: an exact name or "*.suffix"."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return [ln.strip().lower() for ln in lines if ln.strip() and not ln.startswith("#")]


def allowed(host: str, patterns: list[str]) -> bool:
    """Return True if host matches one pattern."""
    host = host.lower().rstrip(".")
    for p in patterns:
        if p.startswith("*.") and host.endswith(p[1:]):
            return True
        if host == p:
            return True
    return False


def pipe(src: socket.socket, dst: socket.socket) -> None:
    """Copy bytes from src to dst until EOF, then half-close dst."""
    try:
        while data := src.recv(65536):
            dst.sendall(data)
    except OSError:
        pass
    finally:
        with contextlib.suppress(OSError):
            dst.shutdown(socket.SHUT_WR)


def splice(a: socket.socket, b: socket.socket) -> None:
    """Copy both directions until both sides close."""
    t = threading.Thread(target=pipe, args=(b, a), daemon=True)
    t.start()
    pipe(a, b)
    t.join()
    a.close()
    b.close()


def read_head(conn: socket.socket) -> bytes:
    """Read the request head, up to the empty line."""
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = conn.recv(4096)
        if not chunk or len(head) > MAX_HEADER:
            return b""
        head += chunk
    return head


def handle(conn: socket.socket, allow_file: Path, log: Path) -> None:
    """Serve one CONNECT request."""
    head = read_head(conn)
    if not head:
        conn.close()
        return
    parts = head.split(b"\r\n", 1)[0].decode("latin-1").split()
    verdict, target = "deny", " ".join(parts[:2])
    upstream = None
    if len(parts) == REQUEST_LINE_PARTS and parts[0] == "CONNECT":
        host, _, port = parts[1].rpartition(":")
        host = host.strip("[]")
        if port == "443" and allowed(host, load_allow(allow_file)):
            try:
                upstream = socket.create_connection((host, 443), timeout=15)
                upstream.settimeout(None)
                verdict = "allow"
            except OSError as exc:
                verdict = f"fail ({exc.strerror or exc})"
    with log.open("a", encoding="utf-8") as f:
        f.write(f"{time.strftime('%H:%M:%S')} {verdict} {target}\n")
    if upstream is None:
        conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        conn.close()
        return
    conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    splice(conn, upstream)


def serve(sock_path: str, allow_file: str, log_file: str) -> None:
    """Run the allow-list proxy on a Unix socket."""
    allow, log, sock = Path(allow_file), Path(log_file), Path(sock_path)
    load_allow(allow)
    sock.unlink(missing_ok=True)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    sock.chmod(0o600)
    srv.listen(64)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn, allow, log), daemon=True).start()


def bridge(port: str, sock_path: str) -> None:
    """Forward 127.0.0.1:port to the Unix socket."""
    srv = socket.create_server(("127.0.0.1", int(port)))
    while True:
        conn, _ = srv.accept()
        up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            up.connect(sock_path)
        except OSError:
            conn.close()
            continue
        threading.Thread(target=splice, args=(conn, up), daemon=True).start()


def main(argv: list[str]) -> int:
    """Dispatch to serve or bridge."""
    if len(argv) == SERVE_ARGS and argv[0] == "serve":
        serve(*argv[1:])
    elif len(argv) == BRIDGE_ARGS and argv[0] == "bridge":
        bridge(*argv[1:])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
