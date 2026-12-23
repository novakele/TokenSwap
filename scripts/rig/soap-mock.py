"""Throwaway SOAP mock for the WS-Security rig flow. NOT shipped.
/sts  -> 200 + a WS-Trust RSTR carrying BinarySecurityToken ABC.DEF (fixture F4).
/svc  -> 200 iff the request body carries that token in a BinarySecurityToken,
         else 401 — so the rig's A/B (gated without TokenSwap, authed with it)
         proves obtain(soap extract) + inject(wsse) end to end.
Usage: python3 soap-mock.py 9097
"""

import re
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

F4 = (
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>'
    '<t:RequestSecurityTokenResponse xmlns:t="http://docs.oasis-open.org/ws-sx/ws-trust/200512">'
    '<t:RequestedSecurityToken>'
    '<wsse:BinarySecurityToken xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">ABC.DEF</wsse:BinarySecurityToken>'
    '</t:RequestedSecurityToken></t:RequestSecurityTokenResponse></s:Body></s:Envelope>'
)

TOKEN_RE = re.compile(r"BinarySecurityToken[^>]*>\s*ABC\.DEF\s*<")


class H(BaseHTTPRequestHandler):
    def _handle(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        if self.path.startswith("/sts"):
            self._send(200, F4)
        elif self.path.startswith("/svc"):
            ok = TOKEN_RE.search(body) is not None
            self._send(200 if ok else 401, "ok" if ok else "no wsse token")
        else:
            self._send(404, "nope")

    do_POST = _handle
    do_GET = _handle

    def _send(self, code, text):
        b = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
