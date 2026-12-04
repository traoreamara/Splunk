# -*- coding: utf-8 -*-
"""Upstream provider adapters (RM-031, RM-032). Input and output are always OpenAI chat/completions.

provider "openai"    : any OpenAI-compatible endpoint (OpenAI, Azure OpenAI v1, Groq, Mistral, vLLM, Ollama /v1)
provider "anthropic" : Anthropic Messages API

Copyright 2026 Amara Traore - Apache-2.0
"""
import json
import ssl
import time
import urllib.error
import urllib.request
import uuid


class UpstreamError(Exception):
    def __init__(self, status, message):
        Exception.__init__(self, message)
        self.status = status


def _ssl_context(route):
    ctx = ssl.create_default_context()
    ca = route.get("ca_bundle")
    if ca:
        ctx.load_verify_locations(cafile=ca)
    else:
        try:
            import certifi  # bundled with Splunk's Python
            ctx.load_verify_locations(cafile=certifi.where())
        except Exception:
            pass
    return ctx


def _post(url, payload, headers, route, timeout):
    data = json.dumps(payload).encode("utf-8")
    h = {"Content-Type": "application/json", "User-Agent": "ai-privacy-gateway/0.1"}
    h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h, method="POST")
    handlers = [urllib.request.HTTPSHandler(context=_ssl_context(route))]
    if route.get("no_proxy"):
        handlers.insert(0, urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        raise UpstreamError(e.code, "upstream HTTP %d: %s" % (e.code, body[:500]))
    except (urllib.error.URLError, OSError) as e:
        raise UpstreamError(502, "upstream unreachable: %s" % e)
    except ValueError:
        raise UpstreamError(502, "upstream returned invalid JSON")


def call(route, body, api_key, timeout):
    p = route.get("provider", "openai")
    if p == "openai":
        return _openai(route, body, api_key, timeout)
    if p == "anthropic":
        return _anthropic(route, body, api_key, timeout)
    raise UpstreamError(500, "unknown provider %r" % p)


def _openai(route, body, api_key, timeout):
    url = route["base_url"].rstrip("/") + "/chat/completions"
    payload = dict(body)
    payload["stream"] = False
    payload.pop("stream_options", None)
    headers = {}
    if api_key:
        headers["Authorization"] = "Bearer %s" % api_key
    _, out = _post(url, payload, headers, route, timeout)
    return out


def _anthropic(route, body, api_key, timeout):
    url = route["base_url"].rstrip("/") + "/v1/messages"
    system, msgs = [], []
    for m in body.get("messages", []):
        role, content = m.get("role"), m.get("content")
        if isinstance(content, list):
            content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
        if role in ("system", "developer"):
            system.append(content or "")
        elif role in ("user", "assistant"):
            if msgs and msgs[-1]["role"] == role:
                msgs[-1]["content"] += "\n\n" + (content or "")
            else:
                msgs.append({"role": role, "content": content or ""})
    payload = {"model": body["model"], "messages": msgs,
               "max_tokens": int(body.get("max_tokens") or body.get("max_completion_tokens") or 1024)}
    if system:
        payload["system"] = "\n\n".join(system)
    for k in ("temperature", "top_p", "stop_sequences"):
        if k in body:
            payload[k] = body[k]
    headers = {"x-api-key": api_key or "", "anthropic-version": route.get("anthropic_version", "2023-06-01")}
    _, out = _post(url, payload, headers, route, timeout)
    text = "".join(c.get("text", "") for c in out.get("content", []) if c.get("type") == "text")
    usage = out.get("usage", {})
    stop = {"end_turn": "stop", "max_tokens": "length", "stop_sequence": "stop"}.get(out.get("stop_reason"), "stop")
    return {
        "id": "chatcmpl-" + (out.get("id") or uuid.uuid4().hex),
        "object": "chat.completion",
        "created": int(time.time()),
        "model": out.get("model", body["model"]),
        "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": stop}],
        "usage": {"prompt_tokens": usage.get("input_tokens", 0), "completion_tokens": usage.get("output_tokens", 0),
                  "total_tokens": usage.get("input_tokens", 0) + usage.get("output_tokens", 0)},
    }
