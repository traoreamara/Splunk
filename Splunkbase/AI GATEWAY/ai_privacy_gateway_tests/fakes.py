# -*- coding: utf-8 -*-
"""Test doubles: a fake splunkd (KV store, storage/passwords, conf, current-context) and
fake LLM providers (OpenAI-compatible echo and Anthropic echo) that record what they receive."""
import json
import re
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeSplunkd(object):
    def __init__(self, conf=None, caps=("aipg_admin",)):
        self.kv = {}          # coll -> {key: doc}
        self.passwords = {}   # name -> value
        self.conf = conf or {}
        self.caps = list(caps)
        self.lock = threading.Lock()
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj=None):
                data = json.dumps(obj).encode() if obj is not None else b""
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _body(self):
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n).decode() if n else ""

            def handle_any(self, method):
                u = urllib.parse.urlsplit(self.path)
                q = dict(urllib.parse.parse_qsl(u.query))
                path = urllib.parse.unquote(u.path)
                if not (self.headers.get("Authorization") or "").startswith("Splunk "):
                    return self._send(401, {"messages": [{"text": "no auth"}]})
                m = re.match(r"^/servicesNS/nobody/ai_privacy_gateway/storage/collections/data/([^/]+)(?:/(.+))?$", path)
                if m:
                    return outer._kv(self, method, m.group(1), m.group(2), q)
                m = re.match(r"^/servicesNS/nobody/ai_privacy_gateway/storage/passwords(?:/(.+))?$", path)
                if m:
                    return outer._pw(self, method, m.group(1))
                m = re.match(r"^/servicesNS/nobody/ai_privacy_gateway/configs/conf-([^/]+)/(.+)$", path)
                if m:
                    c = outer.conf.get(m.group(1), {}).get(m.group(2))
                    return self._send(404, {}) if c is None else self._send(200, {"entry": [{"content": c}]})
                if path == "/services/authentication/current-context":
                    return self._send(200, {"entry": [{"content": {"username": "tester", "capabilities": outer.caps}}]})
                return self._send(404, {"messages": [{"text": "unknown " + path}]})

            def do_GET(self):
                self.handle_any("GET")

            def do_POST(self):
                self.handle_any("POST")

            def do_DELETE(self):
                self.handle_any("DELETE")

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    @property
    def uri(self):
        return "http://127.0.0.1:%d" % self.port

    def _kv(self, h, method, coll, key, q):
        with self.lock:
            c = self.kv.setdefault(coll, {})
            if method == "GET" and key is None:
                docs = list(c.values())
                return h._send(200, docs)
            if method == "GET":
                return h._send(200, c[key]) if key in c else h._send(404, {})
            if method == "POST" and key == "batch_save":
                for d in json.loads(h._body()):
                    c[d["_key"]] = d
                return h._send(200, [])
            if method == "POST":
                d = json.loads(h._body())
                k = key or d.get("_key") or str(len(c) + 1)
                d["_key"] = k
                c[k] = d
                return h._send(200, {"_key": k})
            if method == "DELETE" and key:
                c.pop(key, None)
                return h._send(200)
            if method == "DELETE":
                qq = json.loads(q.get("query") or "{}")
                lt = qq.get("expires", {}).get("$lt")
                for k in [k for k, d in c.items() if lt is not None and d.get("expires", 0) < lt]:
                    del c[k]
                return h._send(200)

    def _pw(self, h, method, name):
        with self.lock:
            if method == "GET" and name:
                n = name[len("aipg:"):-1] if name.startswith("aipg:") else name
                if n not in self.passwords:
                    return h._send(404, {})
                return h._send(200, {"entry": [{"content": {"clear_password": self.passwords[n]}}]})
            if method == "POST" and not name:
                f = dict(urllib.parse.parse_qsl(h._body()))
                self.passwords[f["name"]] = f["password"]
                return h._send(201, {})
            if method == "POST":
                f = dict(urllib.parse.parse_qsl(h._body()))
                self.passwords[name[len("aipg:"):-1]] = f["password"]
                return h._send(200, {})
            if method == "DELETE":
                n = name[len("aipg:"):-1]
                if n not in self.passwords:
                    return h._send(404, {})
                del self.passwords[n]
                return h._send(200, {})


class FakeLLM(object):
    """kind='openai': answers 'ECHO: <last user message>'. kind='anthropic': same through the Messages API."""

    def __init__(self, kind="openai", status=200, port=0):
        self.kind = kind
        self.status = status
        self.received = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n).decode())
                outer.received.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
                last = [m for m in body.get("messages", []) if m.get("role") == "user"][-1]["content"]
                if outer.kind == "openai":
                    resp = {"id": "x", "object": "chat.completion", "created": 1, "model": body["model"],
                            "choices": [{"index": 0, "message": {"role": "assistant", "content": "ECHO: " + last}, "finish_reason": "stop"}],
                            "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}}
                else:
                    resp = {"id": "msg_1", "type": "message", "role": "assistant", "model": body["model"],
                            "content": [{"type": "text", "text": "ECHO: " + last}], "stop_reason": "end_turn",
                            "usage": {"input_tokens": 11, "output_tokens": 7}}
                data = json.dumps(resp if outer.status == 200 else {"error": "boom"}).encode()
                self.send_response(outer.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.srv = ThreadingHTTPServer(("127.0.0.1", port), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    @property
    def uri(self):
        return "http://127.0.0.1:%d" % self.port
