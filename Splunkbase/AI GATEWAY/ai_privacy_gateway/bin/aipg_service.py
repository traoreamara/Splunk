# -*- coding: utf-8 -*-
"""AI Privacy Gateway service - launched and supervised by splunkd as a scripted input (RM-012.3).

Writes nothing to stdout/stderr (RM-012.4): technical log in $SPLUNK_HOME/var/log/aipg/aipg_gateway.log,
audit in $SPLUNK_HOME/var/log/aipg/aipg_audit.log (index aipg_audit).

Copyright 2026 Amara Traore - Apache-2.0
"""
import logging
import logging.handlers
import os
import socket
import ssl
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lib"))
sys.path.insert(0, HERE)

SPLUNK_HOME = os.environ.get("SPLUNK_HOME", "/opt/splunk")
LOG_DIR = os.path.join(SPLUNK_HOME, "var", "log", "aipg")
LOOPBACK = ("127.0.0.1", "::1", "localhost")


def setup_logging():
    os.makedirs(LOG_DIR, exist_ok=True)
    h = logging.handlers.RotatingFileHandler(os.path.join(LOG_DIR, "aipg_gateway.log"), maxBytes=10 * 1024 * 1024, backupCount=5)
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s pid=%(process)d %(threadName)s %(message)s"))
    root = logging.getLogger("aipg")
    root.setLevel(logging.INFO)
    root.addHandler(h)
    root.propagate = False
    sys.stderr = h.stream  # RM-012.4: tracebacks go to our log, never to splunkd.log


def main():
    setup_logging()
    log = logging.getLogger("aipg")
    session_key = sys.stdin.readline().strip()
    from aipg import __version__
    from aipg.server import Gateway, Server, make_handler
    from aipg.splunkrest import RestError, SplunkRest
    from aipg.state import Audit, State, Vault

    if not session_key:
        log.error("no session key on stdin (inputs.conf passAuth missing); exiting")
        return 2
    rest = SplunkRest(session_key)
    state = State(rest)
    for attempt in range(24):  # KV store may not be ready right after splunkd start
        try:
            state.refresh()
            break
        except Exception as e:
            log.warning("initial configuration load failed (attempt %d): %s", attempt + 1, e)
            time.sleep(5)
    else:
        log.error("configuration unavailable; exiting")
        return 3

    audit = Audit(os.path.join(LOG_DIR, "aipg_audit.log"))
    vault = Vault(rest, state)
    gw = Gateway(state, audit, vault)
    s = state.settings
    host, port = s["listen_host"], int(s["listen_port"])
    tls = bool(s.get("tls_cert") and s.get("tls_key"))
    if host not in LOOPBACK and not tls:  # RM-012.2
        log.error("listen_host %s is not loopback and TLS is not configured; refusing to start", host)
        audit.write({"event": "service_error", "error": "non-loopback listen without TLS", "pid": os.getpid()})
        return 4
    try:
        Server.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        srv = Server((host, port), make_handler(gw, int(s["max_body_bytes"])))
    except OSError as e:
        log.error("cannot listen on %s:%d: %s", host, port, e)
        audit.write({"event": "service_error", "error": "bind %s:%d: %s" % (host, port, e), "pid": os.getpid()})
        return 5
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(s["tls_cert"], s["tls_key"])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)

    audit.write({"event": "service_start", "pid": os.getpid(), "ppid": os.getppid(), "version": __version__,
                 "python": sys.version.split()[0], "listen": "%s:%d" % (host, port), "tls": tls,
                 "edition": s.get("edition"), "routes": len(state.routes), "keys": len(state.keys_by_hash),
                 "vault_persistence": vault.enabled})
    log.info("listening on %s:%d tls=%s routes=%d keys=%d", host, port, tls, len(state.routes), len(state.keys_by_hash))

    def refresher():
        while True:
            time.sleep(5)
            try:
                state.maybe_refresh()
            except RestError:
                log.error("splunkd session rejected; exiting so that splunkd relaunches the service")
                audit.write({"event": "service_stop", "reason": "session expired", "pid": os.getpid()})
                os._exit(6)

    threading.Thread(target=refresher, name="aipg-refresh", daemon=True).start()
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
