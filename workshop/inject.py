# SPDX-License-Identifier: AGPL-3.0-or-later
# ruff: noqa: INP001  (a mitmproxy script that `mitmdump -s` loads, not a package module)
"""mitmproxy addon: put the real token into requests to approved hosts only.

The bottle has only the placeholder EMBOTTLE-PLACEHOLDER. Run outside the bottle:

    INJECT_TOKEN=... INJECT_HOSTS=api.example.com mitmdump -s workshop/inject.py

The addon matches the connection target (`flow.request.host`), not the Host header,
because the box controls the Host header. It changes only HTTPS requests and only the
Authorization header. It never logs a header.
"""

import os

from mitmproxy import http

PLACEHOLDER = "EMBOTTLE-PLACEHOLDER"


def _setting(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        msg = f"inject.py: set {name} before you start mitmproxy"
        raise SystemExit(msg)
    return value


TOKEN = _setting("INJECT_TOKEN")
HOSTS = frozenset(h.strip().lower() for h in _setting("INJECT_HOSTS").split(",") if h.strip())


def request(flow: http.HTTPFlow) -> None:
    """Replace the placeholder in the Authorization header for an approved host."""
    req = flow.request
    if req.scheme != "https" or req.host.lower() not in HOSTS:
        return
    auth = req.headers.get("authorization")
    if auth and PLACEHOLDER in auth:
        req.headers["authorization"] = auth.replace(PLACEHOLDER, TOKEN)
