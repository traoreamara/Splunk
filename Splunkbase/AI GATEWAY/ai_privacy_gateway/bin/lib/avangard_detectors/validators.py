# -*- coding: utf-8 -*-
"""Checksum and structure validators. Pure Python, no dependency.

Copyright 2026 Amara Traore - Apache-2.0
"""
import ipaddress
import re

_NON_DIGIT = re.compile(r"\D")
_SPACE_DASH = re.compile(r"[\s-]")

# IBAN length by country (ISO 13616 registry, subset: MENA, UEMOA/CEMAC and main EU partners)
IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AT": 20, "BA": 20, "BE": 16, "BF": 28, "BG": 22, "BH": 22, "BI": 27, "BJ": 28,
    "CF": 27, "CG": 27, "CH": 21, "CI": 28, "CM": 27, "CV": 25, "CY": 28, "CZ": 24, "DE": 22, "DJ": 27,
    "DK": 18, "DZ": 26, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FR": 27, "GA": 27, "GB": 22, "GQ": 27,
    "GR": 27, "GW": 25, "HR": 21, "HU": 28, "IE": 22, "IQ": 23, "IT": 27, "JO": 30, "KM": 27, "KW": 30,
    "LB": 28, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MA": 28, "MC": 27, "MG": 27, "ML": 28,
    "MR": 27, "MT": 31, "MU": 30, "NE": 28, "NL": 18, "NO": 15, "OM": 23, "PL": 28, "PS": 29, "PT": 25,
    "QA": 29, "RO": 24, "SA": 24, "SD": 18, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "SN": 28, "TD": 27,
    "TG": 28, "TN": 24, "TR": 26, "UA": 29, "VA": 22,
}


def digits(s):
    return _NON_DIGIT.sub("", s)


def luhn(number):
    """Luhn checksum on the digits of `number`."""
    d = digits(number)
    if not d:
        return False
    total = 0
    for i, ch in enumerate(reversed(d)):
        n = ord(ch) - 48
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def card_brand(number):
    """Plausible issuer prefix for 13-19 digit payment cards, or None."""
    d = digits(number)
    n = len(d)
    if d.startswith("4") and n in (13, 16, 19):
        return "visa"
    if n == 16 and (51 <= int(d[:2]) <= 55 or 2221 <= int(d[:4]) <= 2720):
        return "mastercard"
    if n == 15 and d[:2] in ("34", "37"):
        return "amex"
    if n in (16, 19) and (d.startswith("6011") or d.startswith("65") or 644 <= int(d[:3]) <= 649):
        return "discover"
    if 16 <= n <= 19 and 3528 <= int(d[:4]) <= 3589:
        return "jcb"
    if 16 <= n <= 19 and d.startswith("62"):
        return "unionpay"
    if 12 <= n <= 19 and d[:2] in ("50", "56", "57", "58", "63", "67"):
        return "maestro"
    return None


def iban(value):
    """ISO 13616: known country length (if listed) and mod-97 == 1."""
    s = _SPACE_DASH.sub("", value).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s):
        return False
    expected = IBAN_LENGTHS.get(s[:2])
    if expected is not None and len(s) != expected:
        return False
    if expected is None and not 15 <= len(s) <= 34:
        return False
    rearranged = s[4:] + s[:4]
    num = "".join(str(int(c, 36)) for c in rearranged)
    return int(num) % 97 == 1


def rib_ma(value):
    """Moroccan RIB, 24 digits: bank(3) + city(3) + account(16) + key(2).
    Key check: the 24-digit number is divisible by 97 (key = 97 - (first22 * 100 mod 97))."""
    d = digits(value)
    if len(d) != 24:
        return False
    return int(d) % 97 == 0


def rib_ma_key(first22):
    """Compute the 2-digit key for a 22-digit Moroccan RIB prefix (used by tests)."""
    k = 97 - (int(first22) * 100) % 97
    return "%02d" % k


DEFAULT_INTERNAL_NETS = (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128",
)


def ip(value):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def ip_is_internal(value, nets):
    addr = ip(value)
    if addr is None:
        return False
    return any(addr.version == n.version and addr in n for n in nets)


def parse_nets(cidrs):
    out = []
    for c in cidrs:
        out.append(ipaddress.ip_network(c, strict=False))
    return tuple(out)
