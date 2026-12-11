"""Serves probe.html to the browser under test and saves what it posts back.

Scratch tool for the mobile browser switch check. Listens on 127.0.0.1 and
::1, port 8765, so "localhost" works whichever address the browser tries.

Usage: python3 -I resultsrv.py <probe.html> <out dir>
"""
import http.server
import json
import os
import re
import socket
import sys
import threading
import time

PAGE = open(sys.argv[1], "rb").read()
OUT = os.path.abspath(sys.argv[2])
os.makedirs(OUT, exist_ok=True)
LOG = open(os.path.join(OUT, "requests.log"), "a", buffering=1)


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        LOG.write("%s %s %s UA=%s\n" % (time.strftime("%H:%M:%S"), self.client_address[0], fmt % args,
                                         self.headers.get("User-Agent", "")))

    def do_GET(self):
        if self.path.startswith("/probe.html"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(PAGE)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        m = re.search(r"tag=([A-Za-z0-9._-]+)", self.path)
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        if m:
            try:
                obj = json.loads(body)
            except ValueError:
                obj = {"unparsed": body}
            obj["post_user_agent"] = self.headers.get("User-Agent", "")
            with open(os.path.join(OUT, m.group(1) + ".json"), "w") as f:
                json.dump(obj, f, indent=1)
        self.send_response(204)
        self.end_headers()


class V6(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6


servers = [http.server.ThreadingHTTPServer(("127.0.0.1", 8765), H)]
try:
    servers.append(V6(("::1", 8765), H))
except OSError as e:
    LOG.write("no ::1 listener: %r\n" % (e,))
for s in servers[1:]:
    threading.Thread(target=s.serve_forever, daemon=True).start()
servers[0].serve_forever()
