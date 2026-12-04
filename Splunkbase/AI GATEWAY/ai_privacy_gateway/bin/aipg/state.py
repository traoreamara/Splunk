# -*- coding: utf-8 -*-
"""Configuration cache (settings, routes, gateway keys, secrets), vault and audit writers.

Copyright 2026 Amara Traore - Apache-2.0
"""
import base64
import hashlib
import json
import logging
import os
import queue
import threading
import time

from .splunkrest import RestError

LOG = logging.getLogger("aipg")

DEFAULT_SETTINGS = {
    "listen_host": "127.0.0.1",
    "listen_port": "8890",
    "edition": "community",
    "vault_ttl_hours": "24",
    "upstream_timeout": "180",
    "refresh_seconds": "30",
    "max_body_bytes": "4194304",
    "tls_cert": "",
    "tls_key": "",
}

VAULT_KEY_NAME = "vault_key"


def route_secret_name(route_id):
    """storage/passwords name of a route's provider key (no colon: colons are realm separators)."""
    return "route__%s" % route_id


def key_hash(plain):
    return hashlib.sha256(plain.encode("utf-8")).hexdigest()


class State(object):
    """Holds a periodically refreshed snapshot of the gateway configuration."""

    def __init__(self, rest):
        self.rest = rest
        self.lock = threading.Lock()
        self.settings = dict(DEFAULT_SETTINGS)
        self.routes = {}
        self.keys_by_hash = {}
        self.secrets = {}
        self.vault_key = None
        self.loaded_at = 0.0

    # ------------------------------------------------------------ loading
    def ensure_vault_key(self):
        k = self.rest.secret_get(VAULT_KEY_NAME)
        if not k:
            k = base64.b64encode(os.urandom(32)).decode("ascii")
            self.rest.secret_set(VAULT_KEY_NAME, k)
            k = self.rest.secret_get(VAULT_KEY_NAME) or k  # re-read: another process may have won the race
        return base64.b64decode(k)

    def refresh(self):
        settings = dict(DEFAULT_SETTINGS)
        settings.update(self.rest.conf_stanza("aipg", "gateway"))
        routes = {}
        for r in self.rest.kv_all("aipg_routes"):
            if r.get("disabled") in (True, "1", 1, "true"):
                continue
            routes[r["_key"]] = r
        keys = {}
        for k in self.rest.kv_all("aipg_keys"):
            if k.get("revoked") in (True, "1", 1, "true"):
                continue
            keys[k["hash"]] = k
        secrets = {}
        for rid in routes:
            try:
                secrets[rid] = self.rest.secret_get(route_secret_name(rid))
            except RestError as e:
                LOG.warning("secret for route %s unreadable: %s", rid, e)
        vk = self.vault_key or self.ensure_vault_key()
        with self.lock:
            self.settings, self.routes, self.keys_by_hash, self.secrets, self.vault_key = settings, routes, keys, secrets, vk
            self.loaded_at = time.time()

    def maybe_refresh(self):
        if time.time() - self.loaded_at >= float(self.settings.get("refresh_seconds", 30)):
            try:
                self.refresh()
            except Exception as e:  # keep serving with the last good snapshot
                LOG.error("configuration refresh failed: %s", e)
                if isinstance(e, RestError) and e.status == 401:
                    raise  # session expired: let the service exit, splunkd relaunches it with a new key

    # ------------------------------------------------------------ lookups
    def key_for(self, plain):
        if not plain:
            return None
        with self.lock:
            return self.keys_by_hash.get(key_hash(plain))

    def route_for(self, key_doc, model):
        """RM-030 / RM-034: route attached to the key that allows the model; default route otherwise."""
        with self.lock:
            ids = key_doc.get("routes") or []
            if isinstance(ids, str):
                ids = [x.strip() for x in ids.split(",") if x.strip()]
            default = key_doc.get("default_route") or (ids[0] if ids else None)
            ordered = [default] + [i for i in ids if i != default]
            # explicit model match first (default route first), then wildcard routes
            for wildcard in (False, True):
                for rid in ordered:
                    r = self.routes.get(rid)
                    if not r:
                        continue
                    allowed = r.get("allowed_models") or ["*"]
                    if (model in allowed) if not wildcard else ("*" in allowed):
                        return r, self.secrets.get(rid)
            return None, None


class Audit(object):
    """Append-only JSON lines file, indexed into aipg_audit by the app's monitor input (RM-050)."""

    def __init__(self, path):
        self.path = path
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.lock = threading.Lock()

    def write(self, event):
        event.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".%03dZ" % (int(time.time() * 1000) % 1000))
        line = json.dumps(event, sort_keys=True, separators=(",", ":"), default=str)
        with self.lock:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line + "\n")


class Vault(object):
    """Encrypted token -> value store in the KV collection aipg_vault (RM-045), written asynchronously.
    Values are AES-GCM encrypted with the vault key; nothing is stored in clear."""

    def __init__(self, rest, state):
        self.rest = rest
        self.state = state
        self.q = queue.Queue(maxsize=10000)
        self.aesgcm_cls = None
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            self.aesgcm_cls = AESGCM
        except Exception as e:
            LOG.error("cryptography unavailable, vault persistence disabled (no clear value is ever stored): %s", e)
        self.last_purge = 0.0
        t = threading.Thread(target=self._worker, name="aipg-vault", daemon=True)
        t.start()

    @property
    def enabled(self):
        return self.aesgcm_cls is not None

    def put(self, route_id, findings, values):
        if not self.enabled:
            return
        try:
            self.q.put_nowait((route_id, findings, values))
        except queue.Full:
            LOG.error("vault queue full, %d tokens not persisted", len(findings))

    def _encrypt(self, token, value):
        nonce = os.urandom(12)
        ct = self.aesgcm_cls(self.state.vault_key).encrypt(nonce, value.encode("utf-8"), token.encode("utf-8"))
        return base64.b64encode(nonce + ct).decode("ascii")

    def _worker(self):
        while True:
            try:
                route_id, findings, values = self.q.get(timeout=60)
            except queue.Empty:
                self._purge()
                continue
            try:
                ttl = float(self.state.settings.get("vault_ttl_hours", 24)) * 3600
                now = time.time()
                docs = []
                for f in findings:
                    docs.append({"_key": f["hmac"], "token": f["token"], "label": f["label"], "type": f["type"],
                                 "route": route_id, "enc": self._encrypt(f["token"], values[f["token"]]),
                                 "created": now, "expires": now + ttl})
                for i in range(0, len(docs), 500):
                    self.rest.kv_batch_save("aipg_vault", docs[i:i + 500])
            except Exception as e:
                LOG.error("vault write failed: %s", e)
            self._purge()

    def _purge(self):
        if time.time() - self.last_purge < 3600:
            return
        self.last_purge = time.time()
        try:
            self.rest.kv_delete("aipg_vault", query={"expires": {"$lt": time.time()}})
        except Exception as e:
            LOG.error("vault purge failed: %s", e)

    def decrypt(self, doc):
        raw = base64.b64decode(doc["enc"])
        return self.aesgcm_cls(self.state.vault_key).decrypt(raw[:12], raw[12:], doc["token"].encode("utf-8")).decode("utf-8")
