# -*- coding: utf-8 -*-
"""Minimal splunkd REST client (stdlib only) for the gateway service and the admin handler.

Copyright 2026 Amara Traore - Apache-2.0
"""
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request

APP = "ai_privacy_gateway"


def mgmt_uri():
    if os.environ.get("AIPG_SPLUNKD_URI"):  # tests only
        return os.environ["AIPG_SPLUNKD_URI"]
    try:
        from splunk.clilib.cli_common import getMgmtUri  # available inside Splunk
        return getMgmtUri()
    except Exception:
        return "https://127.0.0.1:8089"


class RestError(Exception):
    def __init__(self, status, body):
        Exception.__init__(self, "splunkd HTTP %s: %s" % (status, (body or "")[:300]))
        self.status = status
        self.body = body


class SplunkRest(object):
    """Talks to the local splunkd only (loopback, self-signed certificate: no verification)."""

    def __init__(self, session_key, base=None, timeout=15):
        self.session_key = session_key
        self.base = (base or mgmt_uri()).rstrip("/")
        self.timeout = timeout
        self._ctx = ssl.create_default_context()
        self._ctx.check_hostname = False
        self._ctx.verify_mode = ssl.CERT_NONE
        # never send splunkd traffic through an HTTP proxy
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                   urllib.request.HTTPSHandler(context=self._ctx))

    def request(self, method, path, params=None, form=None, body_json=None):
        q = dict(params or {})
        q.setdefault("output_mode", "json")
        url = "%s%s?%s" % (self.base, path, urllib.parse.urlencode(q, doseq=True))
        headers = {"Authorization": "Splunk %s" % self.session_key}
        data = None
        if body_json is not None:
            data = json.dumps(body_json).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif form is not None:
            data = urllib.parse.urlencode(form, doseq=True).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout) as r:
                raw = r.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else None
        except urllib.error.HTTPError as e:
            raise RestError(e.code, e.read().decode("utf-8", "replace"))

    # ---- KV store (app namespace, owner nobody)
    def _kv(self, coll):
        return "/servicesNS/nobody/%s/storage/collections/data/%s" % (APP, coll)

    def kv_all(self, coll, query=None):
        params = {"query": json.dumps(query)} if query else None
        return self.request("GET", self._kv(coll), params=params) or []

    def kv_get(self, coll, key):
        try:
            return self.request("GET", "%s/%s" % (self._kv(coll), urllib.parse.quote(key, safe="")))
        except RestError as e:
            if e.status == 404:
                return None
            raise

    def kv_save(self, coll, doc):
        if doc.get("_key") and self.kv_get(coll, doc["_key"]) is not None:
            return self.request("POST", "%s/%s" % (self._kv(coll), urllib.parse.quote(doc["_key"], safe="")), body_json=doc)
        return self.request("POST", self._kv(coll), body_json=doc)

    def kv_batch_save(self, coll, docs):
        return self.request("POST", "%s/batch_save" % self._kv(coll), body_json=docs)

    def kv_delete(self, coll, key=None, query=None):
        if key is not None:
            return self.request("DELETE", "%s/%s" % (self._kv(coll), urllib.parse.quote(key, safe="")))
        return self.request("DELETE", self._kv(coll), params={"query": json.dumps(query or {})})

    # ---- storage/passwords (realm "aipg")
    def _pw_name(self, name):
        return urllib.parse.quote("aipg:%s:" % name, safe="")

    def secret_get(self, name):
        try:
            r = self.request("GET", "/servicesNS/nobody/%s/storage/passwords/%s" % (APP, self._pw_name(name)))
        except RestError as e:
            if e.status == 404:
                return None
            raise
        return r["entry"][0]["content"].get("clear_password")

    def secret_set(self, name, value):
        base = "/servicesNS/nobody/%s/storage/passwords" % APP
        if self.secret_get(name) is None:
            self.request("POST", base, form={"realm": "aipg", "name": name, "password": value})
        else:
            self.request("POST", "%s/%s" % (base, self._pw_name(name)), form={"password": value})

    def secret_delete(self, name):
        try:
            self.request("DELETE", "/servicesNS/nobody/%s/storage/passwords/%s" % (APP, self._pw_name(name)))
        except RestError as e:
            if e.status != 404:
                raise

    # ---- app configuration (aipg.conf)
    def conf_stanza(self, conf, stanza):
        try:
            r = self.request("GET", "/servicesNS/nobody/%s/configs/conf-%s/%s" % (APP, conf, urllib.parse.quote(stanza, safe="")))
        except RestError as e:
            if e.status == 404:
                return {}
            raise
        c = r["entry"][0]["content"]
        return {k: v for k, v in c.items() if not k.startswith("eai:") and k != "disabled"}

    def current_capabilities(self):
        r = self.request("GET", "/services/authentication/current-context")
        c = r["entry"][0]["content"]
        return c.get("username"), set(c.get("capabilities", []))
