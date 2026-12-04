# -*- coding: utf-8 -*-
"""Tests for avangard_detectors. Run: python3 -m unittest discover -s tests -v (from the library root)."""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from avangard_detectors import Scanner, load_catalog, validators as v  # noqa: E402


def make_iban(country, bban):
    """Build a valid IBAN from a BBAN (computes the check digits)."""
    num = "".join(str(int(c, 36)) for c in (bban + country + "00"))
    check = 98 - int(num) % 97
    return "%s%02d%s" % (country, check, bban)


RIB22 = "0077800001234567890123"
RIB = RIB22 + v.rib_ma_key(RIB22)
RIB_BAD = RIB22 + ("00" if v.rib_ma_key(RIB22) != "00" else "01")
IBAN_MA = make_iban("MA", RIB)
IBAN_FR = make_iban("FR", "20041010050500013M02606")
IBAN_CI = make_iban("CI", "CI0080111301134291200589")
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0dXNlciJ9.c2lnbmF0dXJlX3Rlc3RfdmFsdWU"


class Base(unittest.TestCase):
    sc = Scanner(edition="enterprise")

    def types(self, text, sc=None):
        return [(f.type, f.value) for f in (sc or self.sc).scan(text)]

    def assertFound(self, text, type_, value, sc=None):
        self.assertIn((type_, value), self.types(text, sc), text)

    def assertNone(self, text, type_=None, sc=None):
        found = self.types(text, sc)
        if type_ is None:
            self.assertEqual(found, [], text)
        else:
            self.assertFalse([x for x in found if x[0] == type_], "%r -> %r" % (text, found))


class TestValidators(unittest.TestCase):
    def test_luhn(self):
        self.assertTrue(v.luhn("4111 1111 1111 1111"))
        self.assertFalse(v.luhn("4111 1111 1111 1112"))

    def test_iban(self):
        for i in (IBAN_MA, IBAN_FR, IBAN_CI, "FR1420041010050500013M02606"):
            self.assertTrue(v.iban(i), i)
        self.assertFalse(v.iban(IBAN_FR[:-1] + "7"))
        self.assertFalse(v.iban("MA64" + "1" * 20))  # wrong length for MA

    def test_rib(self):
        self.assertEqual(len(RIB), 24)
        self.assertTrue(v.rib_ma(RIB))
        self.assertFalse(v.rib_ma(RIB_BAD))
        self.assertFalse(v.rib_ma(RIB[:-1]))

    def test_internal_ip(self):
        nets = v.parse_nets(load_catalog()["defaults"]["internal_nets"])
        self.assertTrue(v.ip_is_internal("10.1.2.3", nets))
        self.assertTrue(v.ip_is_internal("fe80::1", nets))
        self.assertFalse(v.ip_is_internal("41.250.12.7", nets))


class TestNetwork(Base):
    def test_ipv4_and_qualifier(self):
        fs = self.sc.scan("login failed from 10.20.30.1 then 41.250.12.7.")
        self.assertEqual([(f.value, f.qualifier) for f in fs], [("10.20.30.1", "INTERNAL"), ("41.250.12.7", "EXTERNAL")])

    def test_ipv4_negatives(self):
        for t in ("version 1.2.3.4.5", "999.1.1.1", "ratio 3.14", "date 2026.12.04", "10.0.0"):
            self.assertNone(t, "ipv4")

    def test_ipv6(self):
        self.assertFound("src=2001:db8::ff00:42:8329 dst", "ipv6", "2001:db8::ff00:42:8329")
        self.assertFound("link fe80::1ff:fe23:4567:890a up", "ipv6", "fe80::1ff:fe23:4567:890a")

    def test_ipv6_negatives(self):
        for t in ("at 10:20:30 utc", "mac aa:bb:cc:dd:ee:ff", "std::vector", "a::b", "x = 1::2"):
            self.assertNone(t, "ipv6")

    def test_custom_internal_net(self):
        sc = Scanner(internal_nets=["41.250.0.0/16"])
        self.assertEqual(sc.scan("from 41.250.12.7")[0].qualifier, "INTERNAL")

    def test_hostname_internal(self):
        self.assertFound("connect to dc01.corp ok", "hostname_internal", "dc01.corp")
        self.assertFound("srv-app.paris.bank.local:8443", "hostname_internal", "srv-app.paris.bank.local")
        sc = Scanner(internal_suffixes=["attijari.ma"])
        self.assertFound("host core01.attijari.ma down", "hostname_internal", "core01.attijari.ma", sc)
        self.assertNone("visit www.google.com", "hostname_internal")
        self.assertNone("user a@b.local", "hostname_internal")  # part of an e-mail


class TestPersonal(Base):
    def test_email(self):
        self.assertFound("user j.dupont1@exemple.ma failed", "email", "j.dupont1@exemple.ma")
        self.assertNone("no email here @ all", "email")

    def test_cin_requires_context(self):
        self.assertFound("CIN: BE123456 du client", "cin_ma", "BE123456")
        self.assertFound("titulaire de la carte nationale A123456", "cin_ma", "A123456")
        self.assertNone("ticket BE123456 closed", "cin_ma")
        self.assertNone("model HTTP2 cin", "cin_ma")

    def test_phone_ma(self):
        for t, val in (("tel +212 6 61 23 45 67", "+212 6 61 23 45 67"), ("appeler 0661234567", "0661234567"),
                       ("fixe 05 22 12 34 56 svp", "05 22 12 34 56"), ("+212661234567", "+212661234567")):
            self.assertFound(t, "phone_ma", val)

    def test_phone_ci(self):
        self.assertFound("contact +225 07 07 12 34 56", "phone_ci", "+225 07 07 12 34 56")
        self.assertFound("tel: 0107123456", "phone_ci", "0107123456")
        self.assertNone("order 0107123456 shipped")
        # 07xxxxxxxx is both a Moroccan and an Ivorian mobile format: always tokenized as PHONE
        self.assertEqual([f.label for f in self.sc.scan("tel: 0707123456")], ["PHONE"])

    def test_phone_e164(self):
        self.assertFound("call +33612345678 now", "phone_e164", "+33612345678")


class TestFinancial(Base):
    def test_cards(self):
        for c in ("4111111111111111", "4111 1111 1111 1111", "5555-5555-5555-4444", "378282246310005"):
            self.assertFound("card %s exp" % c, "card", c)

    def test_card_negatives(self):
        for t in ("4111111111111112", "0000000000000000", "1234567812345678", "id 1796319804278123"):
            self.assertNone(t, "card")

    def test_iban(self):
        spaced = " ".join(IBAN_FR[i:i + 4] for i in range(0, len(IBAN_FR), 4))
        self.assertFound("iban %s ok" % IBAN_MA, "iban", IBAN_MA)
        self.assertFound("iban %s ok" % spaced, "iban", spaced)
        self.assertNone("iban " + IBAN_FR[:-1] + "9", "iban")
        self.assertFound("IBAN FR14 2004 1010 0505 0001 3M02 606 est valide", "iban", "FR14 2004 1010 0505 0001 3M02 606")

    def test_rib(self):
        self.assertFound("RIB %s" % RIB, "rib_ma", RIB)
        spaced = "%s %s %s %s" % (RIB[:3], RIB[3:6], RIB[6:22], RIB[22:])
        self.assertFound("RIB %s" % spaced, "rib_ma", spaced)
        self.assertNone("RIB %s" % RIB_BAD, "rib_ma")

    def test_rib_inside_iban_is_iban(self):
        self.assertEqual(self.types("virement %s" % IBAN_MA), [("iban", IBAN_MA)])


class TestSecrets(Base):
    def test_known_tokens(self):
        cases = {
            "secret_aws_access_key": "AKIAIOSFODNN7EXAMPLE",
            "secret_github_token": "ghp_" + "a1B2c3D4e5" * 4,
            "secret_slack_token": "xoxb-123456789012-abcdefghijkl",
            "secret_anthropic_key": "sk-ant-api03-" + "x1Y2z3" * 5,
            "secret_openai_key": "sk-proj-" + "Q9w8E7r6" * 4,
            "secret_google_api_key": "AIza" + "Sy" + "A1b2C3d4E5" * 3 + "xyz",
            "secret_jwt": JWT,
        }
        for t, val in cases.items():
            self.assertFound("value=%s end" % val if t != "secret_jwt" else "tok %s end" % val, t, val)

    def test_anthropic_not_openai(self):
        val = "sk-ant-api03-" + "x1Y2z3" * 5
        self.assertEqual(self.types(val), [("secret_anthropic_key", val)])

    def test_private_key(self):
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nabc\n-----END RSA PRIVATE KEY-----"
        self.assertFound("key:\n%s\n" % pem, "secret_private_key", pem)

    def test_url_credentials(self):
        self.assertFound("db=postgres://admin:S3cr3t!x@10.0.0.5:5432/app", "secret_url_credentials", "admin:S3cr3t!x")
        self.assertNone("postgres://admin:***@host/db", "secret_url_credentials")

    def test_assignment(self):
        self.assertFound('password="Tr0ub4dor&3"', "secret_assignment", "Tr0ub4dor")
        self.assertFound("api_key: 9f8e7d6c5b4a", "secret_assignment", "9f8e7d6c5b4a")
        for t in ("password=******", "password=<redacted>", "password=${DB_PASS}", "the password policy is strict"):
            self.assertNone(t, "secret_assignment")

    def test_bearer(self):
        self.assertFound("Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345", "secret_bearer", "abcdefghijklmnopqrstuvwxyz012345")
        self.assertFound("Authorization: Bearer %s" % JWT, "secret_jwt", JWT)  # JWT wins over bearer

    def test_actions(self):
        acts = {f.type: f.action for f in self.sc.scan("AKIAIOSFODNN7EXAMPLE 4111111111111111 a@b.ma")}
        self.assertEqual(acts, {"secret_aws_access_key": "block", "card": "block", "email": "tokenize"})


class TestEditionAndConfig(Base):
    def test_community_excludes_enterprise_types(self):
        sc = Scanner(edition="community")
        text = "RIB %s CIN: BE123456 tel 0661234567 dc01.corp a@b.ma" % RIB
        self.assertEqual([t for t, _ in self.types(text, sc)], ["email"])

    def test_types_filter(self):
        sc = Scanner(types=["email"])
        self.assertEqual(self.types("10.0.0.1 a@b.ma", sc), [("email", "a@b.ma")])

    def test_community_cannot_enable_enterprise(self):
        sc = Scanner(types=["rib_ma"], edition="community")
        self.assertEqual(self.types("RIB %s" % RIB, sc), [])

    def test_override_action(self):
        sc = Scanner(overrides={"card": {"action": "tokenize"}})
        self.assertEqual(sc.scan("4111111111111111")[0].action, "tokenize")

    def test_custom_rules(self):
        sc = Scanner(custom_rules=[
            {"id": "r1", "label": "client", "values": ["SOCIETE ALPHA", "Beta SARL"], "action": "tokenize"},
            {"id": "r2", "label": "contrat", "pattern": r"\b(CTR-\d{6})\b", "priority": 90},
        ])
        fs = sc.scan("contrat CTR-123456 pour Societe Alpha et beta sarl")
        self.assertEqual([(f.type, f.label, f.value, f.rule_id) for f in fs], [
            ("custom", "CONTRAT", "CTR-123456", "r2"),
            ("custom", "CLIENT", "Societe Alpha", "r1"),
            ("custom", "CLIENT", "beta sarl", "r1"),
        ])


class TestOverlapAndPositions(Base):
    def test_no_overlaps_and_sorted(self):
        text = ("ERROR user j.dupont@exemple.ma from 10.20.30.3 card 4111111111111111 "
                "RIB %s iban %s jwt %s" % (RIB, IBAN_MA, JWT))
        fs = self.sc.scan(text)
        for a, b in zip(fs, fs[1:]):
            self.assertLessEqual(a.end, b.start)
        for f in fs:
            self.assertEqual(text[f.start:f.end], f.value)
        self.assertEqual([f.type for f in fs], ["email", "ipv4", "card", "rib_ma", "iban", "secret_jwt"])

    def test_aitk_prompt_sample(self):
        text = "Explique cet evenement : login failed for user j.dupont3@exemple.ma from 10.20.30.3 (RIB %s)" % RIB
        self.assertEqual([(f.type, f.qualifier) for f in self.sc.scan(text)],
                         [("email", None), ("ipv4", "INTERNAL"), ("rib_ma", None)])

    def test_empty(self):
        self.assertEqual(self.sc.scan(""), [])
        self.assertEqual(self.sc.scan(None), [])


class TestPerformance(Base):
    def test_budget(self):
        """RM-035: the gateway adds at most 100 ms p95; detection on a 10 KB prompt must stay well below."""
        line = ("2026-12-04T10:00:00Z host=dc01.corp user=a.b@exemple.ma src=10.1.2.3 dst=41.250.12.7 "
                "action=allowed bytes=1234 msg=\"session opened for user admin\"\n")
        text = (line * (10240 // len(line) + 1))[:10240]
        self.sc.scan(text)
        runs = []
        for _ in range(20):
            t0 = time.perf_counter()
            self.sc.scan(text)
            runs.append(time.perf_counter() - t0)
        runs.sort()
        p95 = runs[int(len(runs) * 0.95) - 1] * 1000
        sys.stderr.write("\n  scan 10 KB p95 = %.1f ms\n" % p95)
        self.assertLess(p95, 50.0)


if __name__ == "__main__":
    unittest.main()
