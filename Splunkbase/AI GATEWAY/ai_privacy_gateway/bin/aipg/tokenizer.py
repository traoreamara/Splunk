# -*- coding: utf-8 -*-
"""Tokenization of request bodies and detokenization of responses (RM-040, RM-042 to RM-044, RM-046).

Token format: <LABEL[_QUALIFIER]_xxxxxxxx>, xxxxxxxx = first 8 hex chars of
HMAC-SHA256(vault_key, route \\0 label \\0 value). The same value always gets the
same token on a route (RM-043), across concurrent requests and service restarts,
without shared state. A collision inside one request gets a _2, _3 ... suffix.

Copyright 2026 Amara Traore - Apache-2.0
"""
import hashlib
import hmac
import re

# JSON keys whose string values are protocol fields, never user content
SKIP_KEYS = frozenset(("model", "role", "type", "id", "tool_call_id", "object", "stop", "response_format",
                       "tool_choice", "finish_reason", "stream", "user", "name"))

TOKEN_RX = re.compile(r"<?\b([A-Z]{2,10}(?:_(?:INTERNAL|EXTERNAL))?_[0-9a-f]{8}(?:_\d{1,3})?)\b>?")


def value_hmac(vault_key, route_id, label, value):
    msg = ("%s\x00%s\x00%s" % (route_id, label, value)).encode("utf-8")
    return hmac.new(vault_key, msg, hashlib.sha256).hexdigest()


class Blocked(Exception):
    def __init__(self, labels):
        Exception.__init__(self, "blocked: %s" % ", ".join(sorted(labels)))
        self.labels = sorted(labels)


class RequestTokens(object):
    """Per-request mapping token -> value, plus findings for the audit."""

    def __init__(self, vault_key, route_id):
        self.vault_key = vault_key
        self.route_id = route_id
        self.by_token = {}   # token (without <>) -> value
        self.by_value = {}   # (label, value) -> token
        self.findings = []   # dicts: type, label, qualifier, hmac, token, action

    def token_for(self, f):
        label = f.label + ("_" + f.qualifier if f.qualifier else "")
        k = (label, f.value)
        if k in self.by_value:
            return self.by_value[k]
        h = value_hmac(self.vault_key, self.route_id, label, f.value)
        tok = "%s_%s" % (label, h[:8])
        n = 2
        while tok in self.by_token and self.by_token[tok] != f.value:
            tok = "%s_%s_%d" % (label, h[:8], n)
            n += 1
        self.by_token[tok] = f.value
        self.by_value[k] = tok
        self.findings.append({"type": f.type, "label": f.label, "qualifier": f.qualifier, "hmac": h,
                              "token": tok, "action": f.action, "rule_id": f.rule_id})
        return tok


def _tokenize_text(text, scanner, rt, blocked):
    fs = scanner.scan(text)
    if not fs:
        return text
    out = []
    pos = 0
    for f in fs:
        if f.action == "block":
            blocked.add(f.label if f.type != "custom" else "CUSTOM:%s" % f.label)
            continue
        out.append(text[pos:f.start])
        out.append("<%s>" % rt.token_for(f))
        pos = f.end
    out.append(text[pos:])
    return "".join(out)


def tokenize_body(body, scanner, rt):
    """Return a tokenized copy of the JSON body. Raises Blocked if a 'block' type is present."""
    blocked = set()

    def walk(node, key=None):
        if isinstance(node, str):
            return node if key in SKIP_KEYS else _tokenize_text(node, scanner, rt, blocked)
        if isinstance(node, list):
            return [walk(x, key) for x in node]
        if isinstance(node, dict):
            return {k: walk(v, k) for k, v in node.items()}
        return node

    out = walk(body)
    if blocked:
        raise Blocked(blocked)
    return out


def detokenize_text(text, rt):
    if not rt.by_token or not isinstance(text, str):
        return text

    def rep(m):
        v = rt.by_token.get(m.group(1))
        return v if v is not None else m.group(0)

    return TOKEN_RX.sub(rep, text)


def detokenize_obj(node, rt):
    if isinstance(node, str):
        return detokenize_text(node, rt)
    if isinstance(node, list):
        return [detokenize_obj(x, rt) for x in node]
    if isinstance(node, dict):
        return {k: (v if k in SKIP_KEYS else detokenize_obj(v, rt)) for k, v in node.items()}
    return node
