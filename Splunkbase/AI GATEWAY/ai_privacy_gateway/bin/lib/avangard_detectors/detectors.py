# -*- coding: utf-8 -*-
"""Detection engine: built-in detectors, custom rules, overlap resolution.

Copyright 2026 Amara Traore - Apache-2.0
"""
import json
import os
import re
from collections import namedtuple

from . import validators as v

_CATALOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "catalog.json")

Finding = namedtuple("Finding", "type label value start end confidence qualifier category action priority rule_id")


def load_catalog(path=None):
    with open(path or _CATALOG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


class _Det(object):
    """One built-in detector: a regex, the group holding the value, an optional validator,
    optional context keywords (required or boosting) and an optional qualifier function."""

    __slots__ = ("type", "rx", "group", "check", "context", "context_required", "qualify")

    def __init__(self, type_, rx, group=1, check=None, context=None, context_required=False, qualify=None):
        self.type = type_
        self.rx = rx
        self.group = group
        self.check = check
        self.context = context
        self.context_required = context_required
        self.qualify = qualify


def _kw_rx(words):
    alts = "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True))
    return re.compile(r"(?<![\w])(?:%s)(?![\w])" % alts, re.I)


_RX = {
    "email": re.compile(r"(?<![\w.+%-])([A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})(?![\w-])"),
    "ipv4": re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?!\.?\d)"),
    "ipv6": re.compile(r"(?<![:\w.])((?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|(?:\d{1,3}\.){3}\d{1,3})?)(?![:\w])"),
    "card": re.compile(r"(?<![\d-])(\d(?:[ -]?\d){11,18})(?![\d-])"),
    "iban": re.compile(r"(?<![A-Za-z0-9])([A-Za-z]{2}\d{2}(?: ?[A-Za-z0-9]{4}){2,7}(?: ?[A-Za-z0-9]{1,4})?)(?![A-Za-z0-9])"),
    "rib_ma": re.compile(r"(?<![\d])(\d{3} ?\d{3} ?\d{4} ?\d{4} ?\d{4} ?\d{4} ?\d{2}|\d{3} ?\d{3} ?\d{16} ?\d{2})(?!\d)"),
    "cin_ma": re.compile(r"(?<![A-Za-z0-9])([A-Za-z]{1,2}\d{5,6})(?![A-Za-z0-9])"),
    "phone_ma": re.compile(r"(?<![\d+])((?:\+212|00212)[ .-]?\(?0?\)?[ .-]?[5-8](?:[ .-]?\d){8}|0[5-8](?:[ .-]?\d){8})(?![\d])"),
    "phone_ci_intl": re.compile(r"(?<![\d+])((?:\+225|00225)[ .-]?(?:0[157]|2[157])(?:[ .-]?\d){8})(?!\d)"),
    "phone_ci_local": re.compile(r"(?<![\d+])((?:0[157]|2[157])(?:[ .-]?\d){8})(?!\d)"),
    "phone_e164": re.compile(r"(?<![\w+])(\+[1-9]\d{7,14})(?!\d)"),
    "secret_private_key": re.compile(r"(-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]+?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----)"),
    "secret_url_credentials": re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,15}://([^\s:/@?#]+:[^\s@/?#]+)@"),
    "secret_jwt": re.compile(r"(?<![\w-])(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})(?![\w-])"),
    "secret_aws_access_key": re.compile(r"(?<![A-Z0-9])((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16})(?![A-Z0-9])"),
    "secret_github_token": re.compile(r"(?<![\w])(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})(?![\w])"),
    "secret_slack_token": re.compile(r"(?<![\w-])(xox[abposr]-[A-Za-z0-9-]{10,})(?![\w-])"),
    "secret_anthropic_key": re.compile(r"(?<![\w-])(sk-ant-[A-Za-z0-9_-]{20,})(?![\w-])"),
    "secret_openai_key": re.compile(r"(?<![\w-])(sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,})(?![\w-])"),
    "secret_google_api_key": re.compile(r"(?<![\w-])(AIza[0-9A-Za-z_-]{35})(?![\w-])"),
    "secret_azure_storage_key": re.compile(r"AccountKey=([A-Za-z0-9+/]{86}==)"),
    "secret_bearer": re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/-]{20,}=*)"),
    "secret_assignment": re.compile(
        r"""(?i)(?<![\w])(?:password|passwd|pwd|passphrase|secret|client_secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key)(?![\w])"""
        r"""\s*["']?\s*[:=]\s*["']?([^\s"',;&<>]{6,})"""),
}

_PLACEHOLDER = re.compile(r"^(?:\*+|x+|<[^>]*>|\$\{?[\w.]+\}?|%[\w]+%|changeme|password|null|none|true|false|redacted|\[redacted\])$", re.I)


def _not_placeholder(value):
    return not _PLACEHOLDER.match(value) and len(set(value)) > 2


def _card_ok(value):
    d = v.digits(value)
    return 13 <= len(d) <= 19 and len(set(d)) > 1 and v.luhn(d) and v.card_brand(d) is not None


def _ipv4_ok(value):
    a = v.ip(value)
    return a is not None and a.version == 4


def _ipv6_ok(value):
    if value.count(":") < 2 or sum(c.isalnum() for c in value) < 4:
        return False
    a = v.ip(value)
    return a is not None and a.version == 6


def _iban_trim(value):
    """The IBAN regex may swallow a following short word (" ok"): drop trailing
    space-separated groups until the value validates. Returns the valid prefix or False."""
    cur = value
    while True:
        if v.iban(cur):
            return cur
        if " " not in cur:
            return False
        cur = cur.rsplit(" ", 1)[0]


class Scanner(object):
    """Scan text for sensitive values.

    types              iterable of type ids to enable (default: all types allowed by `edition`)
    edition            "community" or "enterprise": types of a higher edition are never enabled
    internal_nets      CIDR list used to qualify IPs as INTERNAL / EXTERNAL
    internal_suffixes  DNS suffixes that make a hostname internal (hostname_internal detector)
    custom_rules       list of dicts: {id, label, pattern | values, case_insensitive, action, priority, category}
    overrides          {type_id: {"action": "tokenize"|"block", ...}} applied over the catalog
    """

    EDITIONS = {"community": 0, "enterprise": 1}

    def __init__(self, types=None, edition="enterprise", internal_nets=None, internal_suffixes=None,
                 custom_rules=None, overrides=None, catalog=None):
        self.catalog = catalog or load_catalog()
        d = self.catalog["defaults"]
        lvl = self.EDITIONS[edition]
        allowed = {t for t, m in self.catalog["types"].items() if self.EDITIONS[m["edition"]] <= lvl}
        self.enabled = allowed if types is None else (set(types) & allowed)
        self.meta = {t: dict(m) for t, m in self.catalog["types"].items()}
        for t, o in (overrides or {}).items():
            if t in self.meta:
                o = dict(o)
                if "action" in o:
                    o["default_action"] = o.pop("action")
                if o.get("default_action") not in (None, "tokenize", "block"):
                    raise ValueError("action must be tokenize or block: %r" % o["default_action"])
                self.meta[t].update(o)
        self.nets = v.parse_nets(internal_nets if internal_nets is not None else d["internal_nets"])
        self.window = int(d.get("context_window", 40))
        self._cin_kw = _kw_rx(d["cin_keywords"])
        self._phone_kw = _kw_rx(d["phone_keywords"])
        suffixes = internal_suffixes if internal_suffixes is not None else d["internal_suffixes"]
        self._dets = self._build(suffixes)
        self._custom = self._build_custom(custom_rules or [])

    # ---------------------------------------------------------------- build
    def _ip_qualifier(self, value):
        return "INTERNAL" if v.ip_is_internal(value, self.nets) else "EXTERNAL"

    def _build(self, suffixes):
        dets = [
            _Det("secret_private_key", _RX["secret_private_key"]),
            _Det("secret_url_credentials", _RX["secret_url_credentials"], check=lambda s: _not_placeholder(s.split(":", 1)[1])),
            _Det("secret_jwt", _RX["secret_jwt"]),
            _Det("secret_aws_access_key", _RX["secret_aws_access_key"]),
            _Det("secret_github_token", _RX["secret_github_token"]),
            _Det("secret_slack_token", _RX["secret_slack_token"]),
            _Det("secret_anthropic_key", _RX["secret_anthropic_key"]),
            _Det("secret_openai_key", _RX["secret_openai_key"]),
            _Det("secret_google_api_key", _RX["secret_google_api_key"]),
            _Det("secret_azure_storage_key", _RX["secret_azure_storage_key"]),
            _Det("secret_bearer", _RX["secret_bearer"], check=_not_placeholder),
            _Det("secret_assignment", _RX["secret_assignment"], check=_not_placeholder),
            _Det("iban", _RX["iban"], check=_iban_trim),
            _Det("rib_ma", _RX["rib_ma"], check=v.rib_ma),
            _Det("card", _RX["card"], check=_card_ok),
            _Det("email", _RX["email"]),
            _Det("cin_ma", _RX["cin_ma"], context=self._cin_kw, context_required=True),
            _Det("phone_ma", _RX["phone_ma"]),
            _Det("phone_ci", _RX["phone_ci_intl"]),
            _Det("phone_ci", _RX["phone_ci_local"], context=self._phone_kw, context_required=True),
            _Det("phone_e164", _RX["phone_e164"]),
            _Det("ipv6", _RX["ipv6"], check=_ipv6_ok, qualify=self._ip_qualifier),
            _Det("ipv4", _RX["ipv4"], check=_ipv4_ok, qualify=self._ip_qualifier),
        ]
        if suffixes:
            alts = "|".join(re.escape(s.strip(".")) for s in sorted(suffixes, key=len, reverse=True))
            rx = re.compile(r"(?i)(?<![\w.@-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:%s))(?![\w.-]*[\w-])" % alts)
            dets.append(_Det("hostname_internal", rx))
        return [d for d in dets if d.type in self.enabled]

    def _build_custom(self, rules):
        out = []
        for r in rules:
            flags = re.I if r.get("case_insensitive", True) else 0
            if r.get("pattern"):
                rx = re.compile(r["pattern"], flags)
                group = 1 if rx.groups >= 1 else 0
            elif r.get("values"):
                alts = "|".join(re.escape(x) for x in sorted(set(r["values"]), key=len, reverse=True) if x)
                rx = re.compile(r"(?<![\w])(%s)(?![\w])" % alts, flags)
                group = 1
            else:
                continue
            out.append((r, rx, group))
        return out

    # ---------------------------------------------------------------- scan
    def _has_context(self, det, text, start, end):
        lo = max(0, start - self.window)
        hi = min(len(text), end + self.window)
        return det.context.search(text, lo, hi) is not None

    def scan(self, text):
        """Return non-overlapping findings sorted by position."""
        if not text:
            return []
        cands = []
        for det in self._dets:
            meta = self.meta[det.type]
            for m in det.rx.finditer(text):
                s, e = m.span(det.group)
                val = m.group(det.group)
                if det.check is not None:
                    ok = det.check(val)
                    if not ok:
                        continue
                    if isinstance(ok, str) and ok != val:  # validator narrowed the value (prefix)
                        val, e = ok, s + len(ok)
                conf = "high"
                if det.context is not None:
                    ctx = self._has_context(det, text, s, e)
                    if det.context_required and not ctx:
                        continue
                q = det.qualify(val) if det.qualify else None
                cands.append(Finding(det.type, meta["label"], val, s, e, conf, q, meta["category"],
                                     meta["default_action"], int(meta["priority"]), None))
        for rule, rx, group in self._custom:
            for m in rx.finditer(text):
                s, e = m.span(group)
                if s == e:
                    continue
                cands.append(Finding("custom", str(rule.get("label", "CUSTOM")).upper(), m.group(group), s, e, "high", None,
                                     rule.get("category", "custom"), rule.get("action", "tokenize"),
                                     int(rule.get("priority", 75)), rule.get("id")))
        return _resolve(cands)


def _resolve(cands):
    """Keep the best finding for overlapping spans: higher priority, then longer span, then earlier."""
    cands.sort(key=lambda f: (-f.priority, -(f.end - f.start), f.start))
    taken = []
    out = []
    for f in cands:
        if any(f.start < e and s < f.end for s, e in taken):
            continue
        taken.append((f.start, f.end))
        out.append(f)
    out.sort(key=lambda f: f.start)
    return out
