# ai_gw_probe_service - test of the gateway launch mechanism (Q-08): started by splunkd as a
# scripted input (inputs.conf), listens on 127.0.0.1:8891, answers after a 3 s delay (Q-02).
# Writes nothing to stdout (stdout of a scripted input is indexed); diagnostics go to stderr.
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ai_gw_probe_http as h  # noqa: E402

HOST, PORT, DELAY = "127.0.0.1", 8891, 3.0
DUMP = os.path.join(os.environ.get("SPLUNK_HOME", "/opt/splunk"), "var", "run", "ai_gw_probe_dump_svc")

if __name__ == "__main__":
    os.makedirs(DUMP, exist_ok=True)
    h.DUMP_DIR = DUMP
    h.DELAY = DELAY
    try:
        srv = h.ThreadingHTTPServer((HOST, PORT), h.Req)
    except OSError as e:
        sys.stderr.write("ai_gw_probe_service: bind %s:%d failed: %s (pid %d)\n" % (HOST, PORT, e, os.getpid()))
        sys.exit(1)
    sys.stderr.write("ai_gw_probe_service: listening on %s:%d pid=%d ppid=%d python=%s started=%s\n" % (
        HOST, PORT, os.getpid(), os.getppid(), sys.version.split()[0], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
    sys.stderr.flush()
    srv.serve_forever()
