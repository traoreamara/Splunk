# ai_gw_probe_http - runs the ai_gw_probe handler as a plain HTTP listener (test only).
# Usage: splunk cmd python3 ai_gw_probe_http.py [--host 127.0.0.1] [--port 8890] [--dump-dir DIR] [--delay SECONDS]
# Same logic and same log file as the splunkd persistent handler; endpoint name "http_listener".
import argparse
import json
import os
import sys
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qsl

# stub the splunk import so the persistent handler module loads outside splunkd
_app = types.ModuleType("splunk.persistconn.application")
class _Base(object):
    def __init__(self):
        pass
_app.PersistentServerConnectionApplication = _Base
for name, mod in (("splunk", types.ModuleType("splunk")),
                  ("splunk.persistconn", types.ModuleType("splunk.persistconn")),
                  ("splunk.persistconn.application", _app)):
    sys.modules.setdefault(name, mod)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ai_gw_probe  # noqa: E402

HANDLER = ai_gw_probe.ProbeHandler(None, None)
DUMP_DIR = None
DELAY = 0.0


class Req(BaseHTTPRequestHandler):
    server_version = "ai_gw_probe_http/0.1"

    def _do(self):
        t_arrival = time.time()
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        req = {
            "method": self.command,
            "rest_path": u.path,
            "path_info": "",
            "query": parse_qsl(u.query),
            "headers": [[k, v] for k, v in self.headers.items()],
            "payload": body,
            "restmap": {"name": "http_listener"},
            "connection": {"src_ip": self.client_address[0], "ssl": False},
            "session": {},
        }
        out = HANDLER.handle(json.dumps(req))
        if DUMP_DIR:
            try:
                fn = os.path.join(DUMP_DIR, "req_%s_%d_%s.json" % (u.path.strip("/").replace("/", "_") or "root", int(t_arrival * 1000), os.urandom(3).hex()))
                with open(fn, "w") as f:
                    json.dump({"method": self.command, "path": self.path,
                               "headers": {k: (ai_gw_probe._mask(v) if k.lower() in ai_gw_probe.SECRET_HEADERS else v)
                                           for k, v in self.headers.items()},
                               "body": body}, f, indent=2)
            except Exception as e:
                sys.stderr.write("dump failed: %r\n" % e)
        if DELAY:
            time.sleep(DELAY)
        data = out.get("payload", "")
        data = data.encode("utf-8") if isinstance(data, str) else data
        self.send_response(int(out.get("status", 200)))
        for k, v in (out.get("headers") or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = _do
    do_POST = _do

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.client_address[0], fmt % args))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8890)
    ap.add_argument("--dump-dir", default=None, help="write every request (secrets masked) as JSON here")
    ap.add_argument("--delay", type=float, default=0.0, help="seconds to wait before answering (concurrency tests)")
    a = ap.parse_args()
    DELAY = a.delay
    if a.dump_dir:
        os.makedirs(a.dump_dir, exist_ok=True)
        DUMP_DIR = a.dump_dir
    srv = ThreadingHTTPServer((a.host, a.port), Req)
    sys.stderr.write("ai_gw_probe_http listening on %s:%d\n" % (a.host, a.port))
    srv.serve_forever()
