# -*- coding: utf-8 -*-
"""
ai_gw_probe - persistent REST handler used to validate the transport contract
of the future AI tokenization gateway.

It answers like an LLM provider (OpenAI, Anthropic, Ollama, Gemini formats)
and reports, in the answer and in a log file, exactly what splunkd handed over:
path, method, headers (secrets masked), session identity, payload shape.

Copyright 2026 Amara Traore - Apache-2.0
"""
import hashlib
import json
import logging
import logging.handlers
import os
import sys
import time
import uuid

from splunk.persistconn.application import PersistentServerConnectionApplication

PROBE_VERSION = "0.2.0"

SECRET_HEADERS = {
    "authorization", "proxy-authorization", "x-api-key", "api-key",
    "x-goog-api-key", "cookie", "x-splunk-authorization", "ocp-apim-subscription-key",
}

LOG_PATH = os.path.join(
    os.environ.get("SPLUNK_HOME", "/opt/splunk"), "var", "log", "splunk", "ai_gw_probe.log"
)


def _logger():
    log = logging.getLogger("ai_gw_probe")
    if not log.handlers:
        log.setLevel(logging.INFO)
        h = logging.handlers.RotatingFileHandler(LOG_PATH, maxBytes=5 * 1024 * 1024, backupCount=3)
        h.setFormatter(logging.Formatter("%(message)s"))
        log.addHandler(h)
        log.propagate = False
    return log


def _mask(value):
    """Never return a secret: scheme, length, short hash, first 4 chars of the credential."""
    if value is None:
        return None
    v = str(value)
    scheme = ""
    cred = v
    if " " in v:
        scheme, cred = v.split(" ", 1)
    return {
        "scheme": scheme,
        "length": len(cred),
        "prefix4": cred[:4],
        "sha256_12": hashlib.sha256(cred.encode("utf-8")).hexdigest()[:12],
    }


def _headers_to_dict(raw):
    out = {}
    if isinstance(raw, dict):
        items = raw.items()
    else:
        items = [(h[0], h[1]) for h in (raw or []) if isinstance(h, (list, tuple)) and len(h) >= 2]
    for k, v in items:
        out[str(k).lower()] = v
    return out


def _payload_summary(payload_str):
    summary = {"bytes": len(payload_str or ""), "json": False}
    if not payload_str:
        return summary, {}
    try:
        body = json.loads(payload_str)
    except Exception:
        summary["first_200"] = payload_str[:200]
        return summary, {}
    summary["json"] = True
    if not isinstance(body, dict):
        return summary, {}
    summary["keys"] = sorted(body.keys())
    summary["model"] = body.get("model")
    summary["stream"] = body.get("stream")
    for k in ("max_tokens", "max_completion_tokens", "temperature", "reasoning_effort"):
        if k in body:
            summary[k] = body.get(k)
    msgs = body.get("messages")
    if isinstance(msgs, list):
        roles = []
        total = 0
        last_user = ""
        for m in msgs:
            if not isinstance(m, dict):
                continue
            roles.append(m.get("role"))
            c = m.get("content")
            text = c if isinstance(c, str) else json.dumps(c)
            total += len(text or "")
            if m.get("role") == "user":
                last_user = text or ""
        summary["messages"] = len(msgs)
        summary["roles"] = roles
        summary["content_chars"] = total
        summary["last_user_first_300"] = last_user[:300]
    if "system" in body:
        s = body.get("system")
        summary["system_chars"] = len(s if isinstance(s, str) else json.dumps(s))
    if "tools" in body:
        summary["tools"] = len(body.get("tools") or [])
    if "contents" in body:
        summary["gemini_contents"] = len(body.get("contents") or [])
    return summary, body


def _detect_format(path, headers, body):
    p = (path or "").lower()
    if p.endswith("/models") or p.endswith("/v1/models"):
        return "openai_models"
    if "anthropic-version" in headers or p.endswith("/messages"):
        return "anthropic"
    if p.endswith("/api/chat") or p.endswith("/api/generate"):
        return "ollama"
    if "generatecontent" in p or "contents" in (body or {}):
        return "gemini"
    return "openai"


def _reply(fmt, text, model, stream):
    model = model or "probe-model"
    rid = uuid.uuid4().hex[:24]
    now = int(time.time())
    if fmt == "openai_models":
        return {"object": "list", "data": [{"id": "probe-model", "object": "model", "owned_by": "ai_gw_probe"}]}, "application/json"
    if fmt == "anthropic":
        return {
            "id": "msg_" + rid, "type": "message", "role": "assistant", "model": model,
            "content": [{"type": "text", "text": text}],
            "stop_reason": "end_turn", "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1},
        }, "application/json"
    if fmt == "ollama":
        return {
            "model": model, "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "message": {"role": "assistant", "content": text}, "response": text,
            "done": True, "done_reason": "stop",
        }, "application/json"
    if fmt == "gemini":
        return {
            "candidates": [{"content": {"role": "model", "parts": [{"text": text}]}, "finishReason": "STOP", "index": 0}],
            "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2},
        }, "application/json"
    if stream:
        chunk = {
            "id": "chatcmpl-" + rid, "object": "chat.completion.chunk", "created": now, "model": model,
            "choices": [{"index": 0, "delta": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
        }
        return "data: " + json.dumps(chunk) + "\n\ndata: [DONE]\n\n", "text/event-stream"
    return {
        "id": "chatcmpl-" + rid, "object": "chat.completion", "created": now, "model": model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
    }, "application/json"


class ProbeHandler(PersistentServerConnectionApplication):
    def __init__(self, command_line, command_arg):
        PersistentServerConnectionApplication.__init__(self)

    def handle(self, in_string):
        t0 = time.time()
        try:
            req = json.loads(in_string)
        except Exception as e:
            return {"payload": json.dumps({"error": "probe could not parse request: %s" % e}), "status": 500}

        headers = _headers_to_dict(req.get("headers"))
        rest_path = req.get("rest_path") or ""
        path_info = req.get("path_info") or ""
        full_path = rest_path + (("/" + path_info) if path_info and not rest_path.endswith(path_info) else "")
        method = req.get("method")
        session = req.get("session") or {}
        connection = req.get("connection") or {}
        payload_str = req.get("payload") or ""
        if not isinstance(payload_str, str):
            payload_str = json.dumps(payload_str)

        summary, body = _payload_summary(payload_str)
        fmt = _detect_format(full_path, headers, body)

        record = {
            "probe_version": PROBE_VERSION,
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "endpoint": (req.get("restmap") or {}).get("name"),
            "method": method,
            "rest_path": rest_path,
            "path_info": path_info,
            "detected_format": fmt,
            "query": req.get("query"),
            "src_ip": connection.get("src_ip"),
            "ssl": connection.get("ssl"),
            "session_user": session.get("user"),
            "session_authtoken_present": bool(session.get("authtoken")),
            "header_names": sorted(headers.keys()),
            "secret_headers": {k: _mask(v) for k, v in headers.items() if k in SECRET_HEADERS},
            "content_type": headers.get("content-type"),
            "user_agent": headers.get("user-agent"),
            "anthropic_version": headers.get("anthropic-version"),
            "payload": summary,
            "request_top_keys": sorted(req.keys()),
            "python": sys.version.split()[0],
            "pid": os.getpid(),
            "ppid": os.getppid(),
        }

        text = "AI_GW_PROBE OK | " + json.dumps({
            "endpoint": record["endpoint"],
            "path": full_path,
            "format": fmt,
            "user": record["session_user"],
            "secret_headers_seen": sorted(record["secret_headers"].keys()),
            "stream": summary.get("stream"),
            "msg": summary.get("messages"),
        }, sort_keys=True)

        reply, ctype = _reply(fmt, text, summary.get("model"), bool(summary.get("stream")))
        record["reply_content_type"] = ctype
        record["elapsed_ms"] = int((time.time() - t0) * 1000)
        try:
            _logger().info(json.dumps(record, sort_keys=True, default=str))
        except Exception:
            pass

        # ?debug=1 returns the full probe record instead of an LLM-shaped answer
        q = req.get("query") or []
        qd = dict((x[0], x[1]) for x in q if isinstance(x, (list, tuple)) and len(x) >= 2) if isinstance(q, list) else (q or {})
        if str(qd.get("debug", "")) == "1":
            return {"payload": json.dumps(record, indent=2, sort_keys=True, default=str), "status": 200,
                    "headers": {"Content-Type": "application/json"}}

        payload = reply if isinstance(reply, str) else json.dumps(reply)
        return {"payload": payload, "status": 200, "headers": {"Content-Type": ctype}}

    def handleStream(self, handle, in_string):
        raise NotImplementedError("PersistentServerConnectionApplication.handleStream")

    def done(self):
        pass
