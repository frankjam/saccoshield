"""A tiny fake SACCO API for trying SaccoShield safely on your own machine.

    python -m saccoshield.demo --vulnerable     # deliberately weak settings
    python -m saccoshield.demo                  # hardened settings

Nothing here is real: the "secrets" are dummy values.
"""

from __future__ import annotations

import argparse
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CALLBACK_TOKEN = "demo-shared-secret"


def make_handler(vulnerable: bool):
    login_attempts = [0]

    class Handler(BaseHTTPRequestHandler):
        server_version = "Apache/2.4.29" if vulnerable else "api"
        sys_version = "PHP/7.2.24" if vulnerable else ""

        def log_message(self, *args):  # keep test output quiet
            pass

        def _send(self, status: int, body: bytes = b"", ctype: str = "application/json", extra: dict | None = None):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            if not vulnerable:
                self.send_header("X-Content-Type-Options", "nosniff")
            origin = self.headers.get("Origin")
            if vulnerable and origin:  # the classic mistake: echo any origin, with credentials
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            path = self.path.split("?")[0]
            if path in ("/", "/api/health"):
                return self._send(200, b'{"status":"ok"}')
            if vulnerable:
                if path == "/.env":
                    return self._send(200, b"DB_PASSWORD=dummy\nMPESA_CONSUMER_SECRET=dummy\n", "text/plain")
                if path == "/actuator/env":
                    return self._send(200, b'{"activeProfiles":["prod"],"propertySources":[]}')
                if path == "/v3/api-docs":
                    return self._send(200, b'{"openapi":"3.0.1","info":{"title":"Demo SACCO API"}}')
            return self._send(404, b'{"error":"not found"}')

        def do_POST(self):
            path, _, query = self.path.partition("?")
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if path == "/api/login":
                if not vulnerable:
                    login_attempts[0] += 1
                    if login_attempts[0] > 5:
                        return self._send(429, b'{"error":"too many attempts"}', extra={"Retry-After": "60"})
                return self._send(401, b'{"error":"invalid credentials"}')
            if path == "/mpesa/callback":
                if not vulnerable and f"token={CALLBACK_TOKEN}" not in query:
                    return self._send(403, b'{"error":"forbidden"}')
                return self._send(200, b'{"ResultCode":0,"ResultDesc":"Accepted"}')
            return self._send(404, b'{"error":"not found"}')

    return Handler


def serve(port: int = 8099, vulnerable: bool = False, background: bool = True) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(vulnerable))
    if background:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def main() -> None:  # pragma: no cover
    p = argparse.ArgumentParser(description="Run a fake SACCO API locally for testing SaccoShield.")
    p.add_argument("--port", type=int, default=8099)
    p.add_argument("--vulnerable", action="store_true")
    a = p.parse_args()
    server = serve(a.port, a.vulnerable, background=False)
    mode = "VULNERABLE" if a.vulnerable else "hardened"
    print(f"Demo SACCO API ({mode}) on http://127.0.0.1:{a.port}/api/health  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":  # pragma: no cover
    main()
