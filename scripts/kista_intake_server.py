#!/usr/bin/env python3
"""Kista Desk intake endpoint.

A tiny HTTP endpoint (Python stdlib only) that accepts ONE JSON
credential object per POST \u2014 the same fields as `kista intake` \u2014
and files it into the vault of the agent named by the object's
`agent` field (default: yrsa) via credstore.store_intake, the exact
code path the CLI intake uses.

Built for the Kista Desk page: Yrsa posts a request naming what
credential is wanted, Volmarr types the password into the page, and
the secret lands in that agent's Kista vault on this machine without
Yrsa ever seeing it. All stored data lives only on this machine.

Security shape:
- Bearer token gate: the token is read from a 0600 file
  (~/.kista/intake.token, override with KISTA_INTAKE_TOKEN_FILE).
  It never appears in this repo, in logs, or in responses.
- Replies carry only {service, vault} \u2014 never the secret.
- Logs record service + agent + timestamp only \u2014 never the body.
- JSON body size cap and a Content-Type check on every request.

Lowest demand: designed for systemd socket activation (see
deploy/kista-intake.socket / .service). Idle = nothing running;
a request starts the process, it answers, and it exits after a
short idle window (KISTA_INTAKE_IDLE_SECONDS, default 30).
Without socket activation it binds the address from
KISTA_INTAKE_HOST:KISTA_INTAKE_PORT (default 127.0.0.1:18711,
loopback only). No real interface address is ever baked into
this code: the bind is the operator's install-time configuration
on their own machine (the env values above, or the socket
unit's ListenStream) -- see the README's Kista Desk section.
"""

import contextlib
import hmac
import io
import json
import os
import socket
import sys
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

try:
    from scripts import credstore as cs
except ImportError:  # run as a loose script: add the repo root
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from scripts import credstore as cs

MAX_BODY = 16384  # 16 KiB cap on the JSON body
DEFAULT_AGENT = "yrsa"
TOKEN_FILE = Path(os.environ.get(
    "KISTA_INTAKE_TOKEN_FILE", str(Path.home() / ".kista" / "intake.token")))
DEFAULT_BIND_HOST = "127.0.0.1"  # loopback only; operators override via env
DEFAULT_BIND_PORT = 18711


def bind_address():
    """(host, port) for a direct (non-socket-activated) run.

    Read from the environment at call time: KISTA_INTAKE_HOST /
    KISTA_INTAKE_PORT. The built-in default is loopback only -- a
    real interface address is the operator's install-time
    configuration on their own machine, never a code literal.
    """
    host = os.environ.get("KISTA_INTAKE_HOST", DEFAULT_BIND_HOST)
    port = int(os.environ.get("KISTA_INTAKE_PORT", str(DEFAULT_BIND_PORT)))
    return host, port
IDLE_SECONDS = float(os.environ.get("KISTA_INTAKE_IDLE_SECONDS", "30"))


def _load_token():
    """Read the shared bearer token from its 0600 file (None if absent)."""
    try:
        return TOKEN_FILE.read_text().strip() or None
    except OSError:
        return None


def _token_ok(auth_header) -> bool:
    token = _load_token()
    if not token or not auth_header:
        return False
    scheme, _, presented = auth_header.partition(" ")
    if scheme.lower() != "bearer" or not presented:
        return False
    return hmac.compare_digest(presented.strip(), token)


def _log(service, agent) -> None:
    """One log line per stored credential: service + agent + time only."""
    ts = datetime.now(timezone.utc).isoformat()
    print(f"{ts} intake stored service={service} agent={agent}",
          file=sys.stderr, flush=True)


def process_request(body: bytes, auth_header):
    """Request core \u2014 no socket involved, so tests can drive it directly.

    Returns (status_code, response_dict). The response never contains
    the secret.
    """
    if not _token_ok(auth_header):
        return 401, {"error": "unauthorized"}
    try:
        payload = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return 400, {"error": "invalid JSON"}
    if not isinstance(payload, dict):
        return 400, {"error": "expected one JSON object"}
    payload.setdefault("agent", DEFAULT_AGENT)
    sink = io.StringIO()
    try:
        with contextlib.redirect_stdout(sink):
            service, vault_dir = cs.store_intake(payload)
    except ValueError as exc:
        return 400, {"error": str(exc)}
    _log(service, payload.get("agent"))
    return 200, {"service": service, "vault": str(vault_dir)}


class IntakeServer(HTTPServer):
    """HTTPServer that stays quiet about idle-connection timeouts."""

    requests_handled = 0

    def process_request(self, request, client_address):
        self.requests_handled += 1
        super().process_request(request, client_address)

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (socket.timeout, TimeoutError, ConnectionResetError)):
            return  # a client held a connection open and let it die — not an error
        super().handle_error(request, client_address)


class IntakeHandler(BaseHTTPRequestHandler):
    """POST /intake only. The request body is never logged."""

    # Bound every connection read: a client that holds a connection
    # open must never pin this on-demand process (it has to idle-exit).
    timeout = 10

    def do_POST(self):
        if self.path.split("?")[0] != "/intake":
            return self._reply(404, {"error": "not found"})
        ctype = self.headers.get("Content-Type", "")
        if not ctype.startswith("application/json"):
            return self._reply(415, {"error": "Content-Type must be application/json"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            return self._reply(413, {"error": "body size out of bounds"})
        body = self.rfile.read(length)
        status, payload = process_request(body, self.headers.get("Authorization"))
        self._reply(status, payload)

    def _reply(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        # Request line + status only \u2014 no headers, no body, no secrets.
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))


def _make_server():
    if os.environ.get("LISTEN_FDS"):
        # systemd socket activation: the listening socket arrives as fd 3.
        sock = socket.fromfd(3, socket.AF_INET, socket.SOCK_STREAM)
        httpd = IntakeServer(bind_address(), IntakeHandler,
                             bind_and_activate=False)
        httpd.socket = sock
        httpd.server_address = sock.getsockname()
        return httpd
    return IntakeServer(bind_address(), IntakeHandler)


def main():
    httpd = _make_server()
    httpd.socket.settimeout(5)
    deadline = time.monotonic() + IDLE_SECONDS
    while time.monotonic() < deadline:
        before = httpd.requests_handled
        try:
            httpd.handle_request()
        except (socket.timeout, TimeoutError):
            continue
        except KeyboardInterrupt:
            break
        # Only a request that was actually served extends the idle
        # window — handle_request also returns on its select timeout,
        # and counting those would keep the process alive forever.
        if httpd.requests_handled > before:
            deadline = time.monotonic() + IDLE_SECONDS
    httpd.server_close()


if __name__ == "__main__":
    main()
