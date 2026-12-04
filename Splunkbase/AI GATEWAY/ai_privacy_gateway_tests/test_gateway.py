# -*- coding: utf-8 -*-
"""End-to-end tests of AI Privacy Gateway against a fake splunkd and fake LLM providers.
Run from this directory:  python3 -m unittest -v test_gateway"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import types
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
APP_BIN = os.path.join(os.path.dirname(HERE), "ai_privacy_gateway", "bin")
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(APP_BIN, "lib"))
sys.path.insert(0, APP_BIN)

# stub the Splunk module used by the admin handler
_m = types.ModuleType("splunk.persistconn.application")
_m.PersistentServerConnectionApplication = type("P", (object,), {"__init__": lambda self: None})
for n, mod in (("splunk", types.ModuleType("splunk")), ("splunk.persistconn", types.ModuleType("splunk.persistconn")),
               ("splunk.persistconn.application", _m)):
    sys.modules.setdefault(n, mod)

from fakes import FakeLLM, FakeSplunkd  # noqa: E402

RIB22 = "0077800001234567890123"
RIB = RIB22 + "%02d" % (97 - (int(RIB22) * 100) % 97)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def http(method, url, body=None, headers=None, timeout=15):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, r.headers.get("Content-Type"), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type"), e.read().decode()


class GatewayE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        cls.splunkd = FakeSplunkd(conf={"aipg": {"gateway": {"listen_host": "127.0.0.1", "listen_port": str(cls.port),
                                                              "edition": "enterprise", "refresh_seconds": "1"}}})
        os.environ["AIPG_SPLUNKD_URI"] = cls.splunkd.uri
        cls.openai = FakeLLM("openai")
        cls.anthropic = FakeLLM("anthropic")
        cls.down = FakeLLM("openai", status=500)
        import aipg_admin
        cls.admin = aipg_admin.AdminHandler(None, None)

        def call(method, path, body=None):
            req = {"method": method, "path_info": path, "payload": json.dumps(body) if body is not None else "",
                   "session": {"authtoken": "user-token"}, "system_authtoken": "system-token"}
            r = cls.admin.handle(json.dumps(req))
            return r["status"], json.loads(r["payload"])
        cls.call = staticmethod(call)

        assert call("POST", "routes", {"id": "mock", "provider": "openai", "base_url": cls.openai.uri + "/v1",
                                       "allowed_models": ["*"], "model_map": {"probe-model": "gpt-upstream"},
                                       "custom_rules": [{"id": "c1", "label": "client", "values": ["SOCIETE ALPHA"]}]})[0] == 200
        assert call("POST", "routes", {"id": "claude", "provider": "anthropic", "base_url": cls.anthropic.uri,
                                       "allowed_models": ["claude-x"]})[0] == 200
        assert call("POST", "routes", {"id": "down", "provider": "openai", "base_url": cls.down.uri + "/v1",
                                       "allowed_models": ["down-model"]})[0] == 200
        assert call("POST", "secrets/mock", {"api_key": "sk-upstream-mock"})[0] == 200
        assert call("POST", "secrets/claude", {"api_key": "sk-ant-upstream"})[0] == 200
        st, k = call("POST", "keys", {"name": "aitk", "routes": ["mock", "claude", "down"], "default_route": "mock"})
        assert st == 200, k
        cls.key, cls.key_id = k["key"], k["id"]
        st, k2 = call("POST", "keys", {"name": "revoked", "routes": ["mock"]})
        cls.revoked_key = k2["key"]
        call("POST", "keys/%s/revoke" % k2["id"])

        cls.home = tempfile.mkdtemp()
        env = dict(os.environ, SPLUNK_HOME=cls.home, AIPG_SPLUNKD_URI=cls.splunkd.uri)
        cls.proc = subprocess.Popen([sys.executable, os.path.join(APP_BIN, "aipg_service.py")], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        cls.proc.stdin.write(b"fake-session-key\n")
        cls.proc.stdin.flush()
        cls.base = "http://127.0.0.1:%d" % cls.port
        for _ in range(50):
            try:
                if http("GET", cls.base + "/health")[0] == 200:
                    break
            except Exception:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("service did not start: " + open(os.path.join(cls.home, "var/log/aipg/aipg_gateway.log")).read())

    @classmethod
    def tearDownClass(cls):
        cls.proc.kill()
        out, err = cls.proc.communicate(timeout=5)
        cls.stdout, cls.stderr = out, err

    def chat(self, content, model="probe-model", key=None, extra=None, headers=None):
        body = {"model": model, "messages": [{"role": "system", "content": "You are a helpful assistant"},
                                             {"role": "user", "content": content}], "max_tokens": 2000, "temperature": 0}
        body.update(extra or {})
        h = {"Authorization": "Bearer %s" % (key or self.key)}
        h.update(headers or {})
        return http("POST", self.base + "/v1/chat/completions", body, h)

    def audit(self):
        p = os.path.join(self.home, "var/log/aipg/aipg_audit.log")
        return [json.loads(l) for l in open(p)]

    # ------------------------------------------------------------------ tests
    def test_01_tokenize_and_detokenize(self):
        prompt = "Explique : login failed for user j.dupont3@exemple.ma from 10.20.30.3 (RIB %s) client SOCIETE ALPHA" % RIB
        st, ct, body = self.chat(prompt)
        self.assertEqual(st, 200, body)
        resp = json.loads(body)
        self.assertEqual(resp["choices"][0]["message"]["content"], "ECHO: " + prompt)   # restored for the client
        self.assertEqual(resp["model"], "probe-model")
        up = self.openai.received[-1]
        sent = up["body"]["messages"][1]["content"]
        for secret in ("j.dupont3@exemple.ma", "10.20.30.3", RIB, "SOCIETE ALPHA"):
            self.assertNotIn(secret, sent)                                               # never sent upstream
        self.assertRegex(sent, r"<EMAIL_[0-9a-f]{8}>.*<IP_INTERNAL_[0-9a-f]{8}>.*<RIB_[0-9a-f]{8}>.*<CLIENT_[0-9a-f]{8}>")
        self.assertEqual(up["body"]["model"], "gpt-upstream")
        self.assertEqual(up["headers"].get("authorization"), "Bearer sk-upstream-mock")  # provider key, not the gateway key
        self.assertEqual(up["body"]["messages"][0]["content"], "You are a helpful assistant")

    def test_02_stable_tokens_across_requests(self):
        self.chat("user a.b@exemple.ma")
        t1 = self.openai.received[-1]["body"]["messages"][1]["content"]
        self.chat("user a.b@exemple.ma")
        t2 = self.openai.received[-1]["body"]["messages"][1]["content"]
        self.assertEqual(t1, t2)

    def test_03_block_secret(self):
        n = len(self.openai.received)
        st, _, body = self.chat("deploy with AKIAIOSFODNN7EXAMPLE now")
        self.assertEqual(st, 403)
        self.assertEqual(json.loads(body)["error"]["code"], "sensitive_data_blocked")
        self.assertNotIn("AKIA", body)
        self.assertEqual(len(self.openai.received), n)                                   # nothing sent

    def test_04_auth(self):
        self.assertEqual(self.chat("x", key="aipg_wrong")[0], 401)
        self.assertEqual(self.chat("x", key=self.revoked_key)[0], 401)
        st, _, _ = http("POST", self.base + "/v1/chat/completions", {"model": "m", "messages": []})
        self.assertEqual(st, 401)

    def test_05_anthropic_route(self):
        st, _, body = self.chat("ip 41.250.12.7", model="claude-x")
        self.assertEqual(st, 200, body)
        self.assertEqual(json.loads(body)["choices"][0]["message"]["content"], "ECHO: ip 41.250.12.7")
        up = self.anthropic.received[-1]
        self.assertEqual(up["path"], "/v1/messages")
        self.assertEqual(up["headers"].get("x-api-key"), "sk-ant-upstream")
        self.assertEqual(up["body"]["system"], "You are a helpful assistant")
        self.assertIn("<IP_EXTERNAL_", up["body"]["messages"][0]["content"])

    def test_06_stream_single_sse(self):
        st, ct, body = self.chat("hello a@b.ma", extra={"stream": True})
        self.assertEqual(st, 200)
        self.assertTrue(ct.startswith("text/event-stream"))
        self.assertTrue(body.endswith("data: [DONE]\n\n"))
        self.assertIn("ECHO: hello a@b.ma", body)

    def test_07_upstream_error(self):
        st, _, body = self.chat("x", model="down-model")
        self.assertEqual(st, 500)
        self.assertEqual(json.loads(body)["error"]["type"], "upstream_error")

    def test_08_models_and_bad_body(self):
        st, _, body = http("GET", self.base + "/v1/models", headers={"Authorization": "Bearer " + self.key})
        self.assertEqual(st, 200)
        self.assertIn("claude-x", body)
        st, _, _ = http("POST", self.base + "/v1/chat/completions", {"model": "m"}, {"Authorization": "Bearer " + self.key})
        self.assertEqual(st, 400)

    def test_09_audit_has_no_clear_values(self):
        self.chat("audit check for user z.z@exemple.ma 10.1.1.1")
        time.sleep(0.2)
        raw = open(os.path.join(self.home, "var/log/aipg/aipg_audit.log")).read()
        for secret in ("z.z@exemple.ma", "10.1.1.1", RIB, "AKIAIOSFODNN7EXAMPLE", self.key, "sk-upstream-mock", "SOCIETE ALPHA"):
            self.assertNotIn(secret, raw)
        evs = self.audit()
        self.assertEqual(evs[0]["event"], "service_start")
        req = [e for e in evs if e.get("event") == "request"]
        decisions = {e["decision"] for e in req}
        self.assertTrue({"tokenize", "block", "deny", "error"} <= decisions, decisions)
        last = [e for e in req if e.get("counts", {}).get("EMAIL")][-1]
        self.assertEqual(last["key_name"], "aitk")
        self.assertIn("IP_INTERNAL", last["counts"])
        self.assertIn("gateway_ms", last)

    def test_10_vault_encrypted(self):
        self.chat("vault check v.v@exemple.ma")
        time.sleep(1.5)
        docs = list(self.splunkd.kv.get("aipg_vault", {}).values())
        self.assertTrue(docs)
        dump = json.dumps(docs)
        self.assertNotIn("v.v@exemple.ma", dump)
        from aipg.state import State, Vault
        from aipg.splunkrest import SplunkRest
        st = State(SplunkRest("k", base=self.splunkd.uri))
        st.refresh()
        v = Vault(SplunkRest("k", base=self.splunkd.uri), st)
        values = {v.decrypt(d) for d in docs}
        self.assertIn("v.v@exemple.ma", values)

    def test_11_latency_budget(self):
        """RM-035: gateway overhead (audit gateway_ms) p95 <= 100 ms."""
        prompt = ("2026-12-04T10:00:00Z host=dc01.corp user=a.b@exemple.ma src=10.1.2.3 dst=41.250.12.7 action=allowed\n" * 60)
        for _ in range(20):
            self.assertEqual(self.chat(prompt)[0], 200)
        time.sleep(0.2)
        g = sorted(e["gateway_ms"] for e in [e for e in self.audit() if e.get("event") == "request" and e.get("status") == 200][-20:])
        p95 = g[int(len(g) * 0.95) - 1]
        sys.stderr.write("\n  gateway overhead p95 = %d ms (6 KB prompt)\n" % p95)
        self.assertLessEqual(p95, 100)

    def test_12_admin_rules(self):
        self.assertEqual(self.call("POST", "routes", {"id": "Bad Id", "base_url": "http://x"})[0], 400)
        self.assertEqual(self.call("POST", "routes", {"id": "x1", "base_url": "ftp://x"})[0], 400)
        self.assertEqual(self.call("POST", "routes", {"id": "x2", "base_url": "http://x", "types": ["nope"]})[0], 400)
        st, keys = self.call("GET", "keys")
        self.assertTrue(all("hash" not in k for k in keys))
        self.splunkd.caps = []
        try:
            self.assertEqual(self.call("GET", "routes")[0], 403)
        finally:
            self.splunkd.caps = ["aipg_admin"]

    def test_13_community_one_route(self):
        self.splunkd.conf["aipg"]["gateway"]["edition"] = "community"
        try:
            self.assertEqual(self.call("POST", "routes", {"id": "another", "base_url": "http://x"})[0], 403)
        finally:
            self.splunkd.conf["aipg"]["gateway"]["edition"] = "enterprise"

    def test_99_no_stdout_stderr(self):
        """RM-012.4: nothing on stdout/stderr (checked after the other tests)."""
        self.assertIsNone(self.proc.poll())


class ZZOutputs(unittest.TestCase):
    def test_streams_empty(self):
        GatewayE2E.tearDownClass()
        self.assertEqual(GatewayE2E.stdout, b"")
        self.assertEqual(GatewayE2E.stderr, b"")
        GatewayE2E.tearDownClass = classmethod(lambda cls: None)


if __name__ == "__main__":
    unittest.main()
