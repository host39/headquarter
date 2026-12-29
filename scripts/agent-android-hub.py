"""A stand-in hub for scripts/agent-android-smoke.sh, on two ports of the host over TLS.

    python3 -I scripts/agent-android-hub.py <port> <certificate> <key> <pin> \
        <portal port> <portal certificate> <portal key>

The first port enrolls any phone as active, or answers 403 like a hub that removed it once a file
named `removed` is in the current directory. The second is a page that leads back to This Phone,
the way the web app does for a person who may open Home and Devices. Each request is one line on
standard error, with its user agent.
"""

import gzip
import json
import os
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SETTINGS = {
    "version": 1,
    "interval": 900,
    "wait": 0,
    "policy": {
        "fields": ["device.hostname", "device.os", "device.uptime", "health.memory", "net.dns"],
        "capabilities": [],
    },
    "pins": [sys.argv[4]],
}
ANSWERS = {
    "/agent/v1/enroll": {
        "device": "00000000-0000-4000-8000-000000000001",
        "state": "active",
        "read_only": False,
        "settings": SETTINGS,
    },
    "/agent/v1/settings": SETTINGS,
    "/agent/v1/poll": {"state": "active", "settings": 1, "commands": []},
}
PAGE = b"""<!doctype html><meta name="viewport" content="width=device-width">
<a style="position:fixed;inset:0;font:24px sans-serif;padding:40px"
href="headquarter://this-phone?places=%2F%2C%2Fdevices">This Phone</a>"""


class Handler(BaseHTTPRequestHandler):
    # The agent keeps its connection for a whole cycle.
    protocol_version = "HTTP/1.1"

    def answer(self, status, kind, body):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_request(self, code="-", size="-"):
        print(self.command, self.path, code, self.headers["User-Agent"], file=sys.stderr, flush=True)


class Hub(Handler):
    def do_POST(self):
        request = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/agent/v1/reports" and os.path.exists("check-consent"):
            if self.headers.get("Content-Encoding") == "gzip":
                request = gzip.decompress(request)
            # Signal once per complete report and print only field IDs.
            fields = {
                ",".join(sorted(sample["values"])) for sample in json.loads(request)["samples"]
            }
            print("CONSENT", " / ".join(sorted(fields)), file=sys.stderr, flush=True)
        removed = os.path.exists("removed")
        body = {"error": "removed"} if removed else ANSWERS.get(self.path, {})
        self.answer(403 if removed else 200, "application/json", json.dumps(body).encode())


class Portal(Handler):
    def do_GET(self):
        self.answer(200, "text/html", PAGE)


def serve(handler, port, certificate, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    server = ThreadingHTTPServer(("127.0.0.1", int(port)), handler)
    # Each connection's own thread does the handshake, so a refused one blocks nobody.
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.serve_forever()


threading.Thread(target=serve, args=(Portal, *sys.argv[5:8]), daemon=True).start()
serve(Hub, *sys.argv[1:4])
