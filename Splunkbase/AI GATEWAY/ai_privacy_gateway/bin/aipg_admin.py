# -*- coding: utf-8 -*-
"""Administration API of AI Privacy Gateway (persistent REST handler, /services/aipg/admin/...).
Requires the capability aipg_admin. Backend of the admin pages; usable with curl.

  GET    /services/aipg/admin/status
  GET    /services/aipg/admin/routes
  POST   /services/aipg/admin/routes              JSON route document (field "id" required)
  DELETE /services/aipg/admin/routes/<id>
  GET    /services/aipg/admin/keys
  POST   /services/aipg/admin/keys                {"name", "routes": [...], "default_route"} -> key shown once
  POST   /services/aipg/admin/keys/<id>/revoke
  POST   /services/aipg/admin/secrets/<route_id>  {"api_key": "..."}  (provider key, storage/passwords)
  DELETE /services/aipg/admin/secrets/<route_id>

Copyright 2026 Amara Traore - Apache-2.0
"""
import json
import os
import re
import secrets as pysecrets
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lib"))
sys.path.insert(0, HERE)

from splunk.persistconn.application import PersistentServerConnectionApplication  # noqa: E402

from aipg import __version__  # noqa: E402
from aipg.splunkrest import RestError, SplunkRest  # noqa: E402
from aipg.state import DEFAULT_SETTINGS, key_hash, route_secret_name  # noqa: E402

ID_RX = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
PROVIDERS = ("openai", "anthropic")
ROUTE_FIELDS = ("provider", "base_url", "allowed_models", "model_map", "upstream_model", "timeout", "types",
                "overrides", "custom_rules", "internal_nets", "internal_suffixes", "fail_open", "keep_tokenized",
                "log_prompt", "ca_bundle", "no_proxy", "anthropic_version", "disabled", "description")


class HttpError(Exception):
    def __init__(self, status, message):
        Exception.__init__(self, message)
        self.status = status


def _validate_route(doc, catalog_types):
    rid = str(doc.get("id") or doc.get("_key") or "")
    if not ID_RX.match(rid):
        raise HttpError(400, "id must match %s" % ID_RX.pattern)
    out = {"_key": rid}
    for k in ROUTE_FIELDS:
        if k in doc:
            out[k] = doc[k]
    if out.get("provider", "openai") not in PROVIDERS:
        raise HttpError(400, "provider must be one of %s" % ", ".join(PROVIDERS))
    out.setdefault("provider", "openai")
    if not re.match(r"^https?://[^\s/]+", str(out.get("base_url", ""))):
        raise HttpError(400, "base_url must be an http(s) URL")
    am = out.get("allowed_models", ["*"])
    if not isinstance(am, list) or not all(isinstance(x, str) for x in am):
        raise HttpError(400, "allowed_models must be a list of strings")
    out["allowed_models"] = am or ["*"]
    if out.get("types") is not None:
        bad = [t for t in out["types"] if t not in catalog_types]
        if bad:
            raise HttpError(400, "unknown types: %s" % ", ".join(bad))
    for o in (out.get("overrides") or {}).values():
        if o.get("action") not in (None, "tokenize", "block"):
            raise HttpError(400, "override action must be tokenize or block")
    for r in out.get("custom_rules") or []:
        if not (r.get("pattern") or r.get("values")):
            raise HttpError(400, "custom rule needs pattern or values")
        if r.get("pattern"):
            try:
                re.compile(r["pattern"])
            except re.error as e:
                raise HttpError(400, "invalid pattern %r: %s" % (r["pattern"], e))
    out["updated"] = time.time()
    return out


class AdminHandler(PersistentServerConnectionApplication):
    def __init__(self, command_line, command_arg):
        PersistentServerConnectionApplication.__init__(self)

    def handle(self, in_string):
        try:
            req = json.loads(in_string)
            status, body = self._dispatch(req)
        except HttpError as e:
            status, body = e.status, {"error": str(e)}
        except RestError as e:
            status, body = 502, {"error": "splunkd: %s" % e}
        except Exception as e:  # never leak a traceback to the client
            status, body = 500, {"error": "internal error: %s" % type(e).__name__}
        return {"payload": json.dumps(body, default=str), "status": status, "headers": {"Content-Type": "application/json"}}

    def _dispatch(self, req):
        user_rest = SplunkRest(req["session"]["authtoken"])
        user, caps = user_rest.current_capabilities()
        if "aipg_admin" not in caps:
            raise HttpError(403, "capability aipg_admin required")
        sysrest = SplunkRest(req["system_authtoken"])
        method = req.get("method", "GET").upper()
        parts = [p for p in (req.get("path_info") or "").split("/") if p]
        payload = req.get("payload") or ""
        body = json.loads(payload) if payload.strip() else {}
        res = parts[0] if parts else "status"

        if res == "status" and method == "GET":
            return 200, self._status(sysrest)
        if res == "routes":
            if method == "GET":
                return 200, sysrest.kv_all("aipg_routes")
            if method == "POST":
                from avangard_detectors import load_catalog
                doc = _validate_route(body, set(load_catalog()["types"]))
                settings = dict(DEFAULT_SETTINGS)
                settings.update(sysrest.conf_stanza("aipg", "gateway"))
                existing = {r["_key"] for r in sysrest.kv_all("aipg_routes")}
                if settings.get("edition") == "community" and doc["_key"] not in existing and existing:
                    raise HttpError(403, "Community edition: one route only (RM-090.1)")
                doc["updated_by"] = user
                sysrest.kv_save("aipg_routes", doc)
                return 200, {"saved": doc["_key"]}
            if method == "DELETE" and len(parts) == 2:
                sysrest.kv_delete("aipg_routes", key=parts[1])
                sysrest.secret_delete(route_secret_name(parts[1]))
                return 200, {"deleted": parts[1]}
        if res == "keys":
            if method == "GET":
                return 200, [{k: v for k, v in d.items() if k != "hash"} for d in sysrest.kv_all("aipg_keys")]
            if method == "POST" and len(parts) == 1:
                name = str(body.get("name") or "").strip()
                routes = body.get("routes") or []
                if not name or not isinstance(routes, list) or not routes:
                    raise HttpError(400, "name and routes[] required")
                known = {r["_key"] for r in sysrest.kv_all("aipg_routes")}
                missing = [r for r in routes if r not in known]
                if missing:
                    raise HttpError(400, "unknown routes: %s" % ", ".join(missing))
                plain = "aipg_" + pysecrets.token_urlsafe(32)
                kid = "k_" + pysecrets.token_hex(6)
                sysrest.kv_save("aipg_keys", {"_key": kid, "name": name, "hash": key_hash(plain), "routes": routes,
                                              "default_route": body.get("default_route") or routes[0],
                                              "created": time.time(), "created_by": user, "revoked": False,
                                              "prefix": plain[:9]})
                return 200, {"id": kid, "key": plain, "note": "Shown once. Store it in the AI app connection now."}
            if method == "POST" and len(parts) == 3 and parts[2] == "revoke":
                doc = sysrest.kv_get("aipg_keys", parts[1])
                if not doc:
                    raise HttpError(404, "unknown key")
                doc.update({"revoked": True, "revoked_at": time.time(), "revoked_by": user})
                sysrest.kv_save("aipg_keys", doc)
                return 200, {"revoked": parts[1]}
        if res == "secrets" and len(parts) == 2:
            if not ID_RX.match(parts[1]):
                raise HttpError(400, "bad route id")
            if method == "POST":
                k = str(body.get("api_key") or "")
                if not k:
                    raise HttpError(400, "api_key required")
                sysrest.secret_set(route_secret_name(parts[1]), k)
                return 200, {"saved": parts[1]}
            if method == "DELETE":
                sysrest.secret_delete(route_secret_name(parts[1]))
                return 200, {"deleted": parts[1]}
        raise HttpError(404, "not found")

    def _status(self, sysrest):
        settings = dict(DEFAULT_SETTINGS)
        settings.update(sysrest.conf_stanza("aipg", "gateway"))
        health = None
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open("http://%s:%s/health" % (settings["listen_host"], settings["listen_port"]), timeout=3) as r:
                health = json.loads(r.read().decode("utf-8"))
        except Exception as e:
            health = {"status": "down", "error": str(e)}
        return {"admin_version": __version__, "settings": settings, "service": health,
                "routes": len(sysrest.kv_all("aipg_routes")),
                "keys_active": sum(1 for k in sysrest.kv_all("aipg_keys") if not k.get("revoked"))}

    def handleStream(self, handle, in_string):
        raise NotImplementedError()

    def done(self):
        pass
