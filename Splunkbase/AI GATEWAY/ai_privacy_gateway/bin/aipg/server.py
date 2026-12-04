# -*- coding: utf-8 -*-
"""HTTP front of the gateway: OpenAI-compatible /v1/chat/completions (RM-011, RM-020 to RM-036, RM-050).

Copyright 2026 Amara Traore - Apache-2.0
"""
import json
import logging
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from avangard_detectors import Scanner

from . import __version__, providers
from .tokenizer import Blocked, RequestTokens, detokenize_obj, tokenize_body

LOG = logging.getLogger("aipg")


def _err(status, message, etype, code=None):
    return status, {"error": {"message": message, "type": etype, "code": code or etype}}


class ScannerCache(object):
    def __init__(self):
        self.lock = threading.Lock()
        self.cache = {}

    def get(self, route, edition):
        sig = json.dumps({k: route.get(k) for k in ("types", "overrides", "custom_rules", "internal_nets", "internal_suffixes")},
                         sort_keys=True) + edition
        rid = route["_key"]
        with self.lock:
            hit = self.cache.get(rid)
            if hit and hit[0] == sig:
                return hit[1]
        sc = Scanner(types=route.get("types") or None, edition=edition,
                     internal_nets=route.get("internal_nets") or None,
                     internal_suffixes=route.get("internal_suffixes") or None,
                     custom_rules=route.get("custom_rules") or None,
                     overrides=route.get("overrides") or None)
        with self.lock:
            self.cache[rid] = (sig, sc)
        return sc


class Gateway(object):
    def __init__(self, state, audit, vault):
        self.state = state
        self.audit = audit
        self.vault = vault
        self.scanners = ScannerCache()

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _client_key(headers):
        a = headers.get("Authorization") or ""
        if a.lower().startswith("bearer "):
            return a[7:].strip()
        return (headers.get("x-api-key") or headers.get("api-key") or "").strip() or None

    def handle_chat(self, headers, raw, src_ip):
        t0 = time.time()
        ev = {"event": "request", "request_id": uuid.uuid4().hex, "src_ip": src_ip, "gateway_version": __version__}
        status, payload, ctype = self._chat(headers, raw, ev)
        ev["status"] = status
        ev["latency_ms"] = int((time.time() - t0) * 1000)
        ev["gateway_ms"] = ev["latency_ms"] - ev.get("upstream_ms", 0)
        try:
            self.audit.write(ev)
        except Exception as e:
            LOG.error("audit write failed: %s", e)
        return status, payload, ctype

    def _chat(self, headers, raw, ev):
        st = self.state
        key_doc = st.key_for(self._client_key(headers))
        if key_doc is None:
            ev["decision"] = "deny"
            return _err(401, "Invalid or missing AI Privacy Gateway key.", "authentication_error", "invalid_api_key") + ("application/json",)
        ev["key_id"] = key_doc.get("_key")
        ev["key_name"] = key_doc.get("name")
        try:
            body = json.loads(raw.decode("utf-8"))
            if not isinstance(body, dict) or not isinstance(body.get("messages"), list):
                raise ValueError("messages missing")
        except Exception as e:
            ev["decision"] = "error"
            ev["error"] = "bad request: %s" % e
            return _err(400, "Invalid request body: %s" % e, "invalid_request_error") + ("application/json",)
        model = body.get("model") or ""
        stream = bool(body.get("stream"))
        ev.update({"client_model": model, "stream": stream, "messages": len(body["messages"])})
        route, secret = st.route_for(key_doc, model)
        if route is None:
            ev["decision"] = "deny"
            ev["error"] = "model not allowed"
            return _err(403, "Model %r is not allowed for this gateway key." % model, "permission_error", "model_not_allowed") + ("application/json",)
        rid = route["_key"]
        ev.update({"route": rid, "provider": route.get("provider", "openai")})

        # ---- tokenization (fail-closed by default, RM-048)
        rt = RequestTokens(st.vault_key, rid)
        try:
            scanner = self.scanners.get(route, st.settings.get("edition", "community"))
            out_body = tokenize_body(body, scanner, rt)
            ev["decision"] = "tokenize" if rt.findings else "allow"
        except Blocked as b:
            ev["decision"] = "block"
            ev["blocked_labels"] = b.labels
            return _err(403, "AI Privacy Gateway blocked this request: sensitive data of type %s must not be sent to an external model."
                        % ", ".join(b.labels), "aipg_blocked", "sensitive_data_blocked") + ("application/json",)
        except Exception as e:
            LOG.exception("tokenization failure")
            if str(route.get("fail_open")).lower() in ("1", "true"):
                ev["decision"] = "allow_fail_open"
                ev["error"] = "tokenization failure: %s" % e
                out_body = body
            else:
                ev["decision"] = "error"
                ev["error"] = "tokenization failure: %s" % e
                return _err(503, "AI Privacy Gateway could not inspect the request; it was not sent.", "aipg_unavailable") + ("application/json",)
        counts = {}
        for f in rt.findings:
            lab = f["label"] + ("_" + f["qualifier"] if f["qualifier"] else "")
            counts[lab] = counts.get(lab, 0) + 1
        ev["tokenized_count"] = len(rt.findings)
        ev["counts"] = counts
        ev["findings"] = [{k: f[k] for k in ("type", "label", "qualifier", "hmac", "token", "rule_id")} for f in rt.findings]
        if str(route.get("log_prompt")).lower() in ("1", "true"):
            ev["prompt_tokenized"] = out_body.get("messages")

        # ---- upstream call
        model_map = route.get("model_map") or {}
        up_model = model_map.get(model) or route.get("upstream_model") or model
        out_body["model"] = up_model
        ev["upstream_model"] = up_model
        timeout = float(route.get("timeout") or st.settings.get("upstream_timeout", 180))
        t_up = time.time()
        try:
            resp = providers.call(route, out_body, secret, timeout)
        except providers.UpstreamError as e:
            ev["upstream_ms"] = int((time.time() - t_up) * 1000)
            ev["decision"] = "error"
            ev["error"] = str(e)[:300]
            code = e.status if 400 <= e.status < 600 else 502
            return _err(code if code != 401 else 502, "Upstream provider error (%s)." % e.status, "upstream_error") + ("application/json",)
        ev["upstream_ms"] = int((time.time() - t_up) * 1000)
        usage = resp.get("usage") or {}
        ev["tokens_prompt"] = usage.get("prompt_tokens")
        ev["tokens_completion"] = usage.get("completion_tokens")

        # ---- detokenization (RM-044) and vault persistence (RM-045)
        if not str(route.get("keep_tokenized")).lower() in ("1", "true"):
            resp = detokenize_obj(resp, rt)
        if rt.findings:
            self.vault.put(rid, rt.findings, rt.by_token)
        resp["model"] = model or resp.get("model")
        if stream:  # RM-033: whole answer in one SSE block
            choice = (resp.get("choices") or [{}])[0]
            chunk = {"id": resp.get("id"), "object": "chat.completion.chunk", "created": resp.get("created"),
                     "model": resp.get("model"),
                     "choices": [{"index": 0, "delta": {"role": "assistant", "content": (choice.get("message") or {}).get("content", "")},
                                  "finish_reason": choice.get("finish_reason", "stop")}]}
            return 200, "data: %s\n\ndata: [DONE]\n\n" % json.dumps(chunk), "text/event-stream"
        return 200, resp, "application/json"

    def handle_models(self, headers):
        key_doc = self.state.key_for(self._client_key(headers))
        if key_doc is None:
            return _err(401, "Invalid or missing AI Privacy Gateway key.", "authentication_error", "invalid_api_key")
        ids = key_doc.get("routes") or []
        models = set()
        for rid in ids:
            r = self.state.routes.get(rid) or {}
            for m in r.get("allowed_models") or []:
                if m != "*":
                    models.add(m)
        return 200, {"object": "list", "data": [{"id": m, "object": "model", "owned_by": "ai-privacy-gateway"} for m in sorted(models)]}


def make_handler(gw, max_body):
    class H(BaseHTTPRequestHandler):
        server_version = "AIPrivacyGateway/%s" % __version__
        protocol_version = "HTTP/1.1"

        def _send(self, status, payload, ctype="application/json"):
            data = payload if isinstance(payload, str) else json.dumps(payload)
            data = data.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            p = self.path.split("?", 1)[0].rstrip("/")
            if p in ("/health", ""):
                return self._send(200, {"status": "ok", "version": __version__})
            if p.endswith("/models"):
                return self._send(*gw.handle_models(self.headers))
            return self._send(*_err(404, "Not found", "not_found"))

        def do_POST(self):
            p = self.path.split("?", 1)[0].rstrip("/")
            n = int(self.headers.get("Content-Length") or 0)
            if n > max_body:
                self.rfile.read(n)
                return self._send(*_err(413, "Request body too large.", "invalid_request_error"))
            raw = self.rfile.read(n) if n else b""
            if p.endswith("/chat/completions"):
                return self._send(*gw.handle_chat(self.headers, raw, self.client_address[0]))
            return self._send(*_err(404, "Not found", "not_found"))

        def log_message(self, fmt, *args):
            LOG.info("%s %s", self.client_address[0], fmt % args)

    return H


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
