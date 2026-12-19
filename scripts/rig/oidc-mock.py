#!/usr/bin/env python3
"""Minimal OAuth2 / OIDC provider for the TokenSwap rig — stdlib only.

Serves just enough to exercise discovery and a token-grant login:
  GET  /.well-known/openid-configuration  -> metadata pointing at /token
  POST /token  (form or JSON)             -> {"access_token": ...} for a
                                             password / client_credentials grant
  GET  /protected                         -> 401 without a Bearer token we issued,
                                             200 with one

Run on the lab VM:  python3 oidc-mock.py 9099
The issuer host is oidc.test (DNS-rewritten to 127.0.0.1 inside Caido), so the
token_endpoint it advertises is reachable both from Caido's sender and the proxy.
"""
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 9099
ISSUER = f"http://oidc.test:{PORT}"
PREFIX = "OIDC_ACCESS_"  # tokens we mint start with this, so /protected can check


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, obj, ctype="application/json"):
        body = (json.dumps(obj) if ctype == "application/json" else obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):  # quiet
        pass

    def do_GET(self):
        if self.path.startswith("/.well-known/openid-configuration"):
            self._send(200, {
                "issuer": ISSUER,
                "token_endpoint": f"{ISSUER}/token",
                "authorization_endpoint": f"{ISSUER}/authorize",
                "userinfo_endpoint": f"{ISSUER}/userinfo",
                "jwks_uri": f"{ISSUER}/jwks",
                "grant_types_supported": ["password", "client_credentials", "authorization_code"],
            })
            return
        if self.path.startswith("/protected"):
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer ") and auth[7:].startswith(PREFIX):
                self._send(200, {"ok": True, "data": "protected resource"})
            else:
                self._send(401, {"error": "unauthorized"})
            return
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self.path.startswith("/token"):
            self._send(404, {"error": "not found"})
            return
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n).decode() if n else ""
        ctype = self.headers.get("Content-Type", "")
        params = {}
        if "json" in ctype:
            try:
                params = json.loads(raw or "{}")
            except json.JSONDecodeError:
                params = {}
        else:
            params = {k: v[0] for k, v in parse_qs(raw).items()}
        grant = params.get("grant_type", "")
        if grant not in ("password", "client_credentials"):
            self._send(400, {"error": "unsupported_grant_type", "got": grant})
            return
        token = f"{PREFIX}{grant}_{int(time.time())}"
        self._send(200, {"access_token": token, "token_type": "Bearer", "expires_in": 3600})


if __name__ == "__main__":
    print(f"oidc-mock on :{PORT} issuer={ISSUER}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
