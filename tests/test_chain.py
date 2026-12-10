"""Offline tests with synthetic certificates. No network."""

import base64
import datetime as dt
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from pqc_survey.analyze import analyze_record, summarize, summary_markdown
from pqc_survey.chain import TrustStore, build_paths, hostname_matches, is_p256, key_label
from pqc_survey.sources import _anchor_hashes

NOW = dt.datetime(2026, 12, 10, 12, 0, tzinfo=dt.UTC)


def key(kind):
    if kind == "p256":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "p384":
        return ec.generate_private_key(ec.SECP384R1())
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def cert(subject, subject_key, issuer=None, issuer_key=None, ca=True, sans=None,
         not_after=NOW + dt.timedelta(days=365)):
    issuer = issuer or subject
    issuer_key = issuer_key or subject_key
    b = (x509.CertificateBuilder()
         .subject_name(name(subject)).issuer_name(name(issuer))
         .public_key(subject_key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(NOW - dt.timedelta(days=30)).not_valid_after(not_after)
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), False)
    return b.sign(issuer_key, hashes.SHA256())


class Hierarchy:
    """root (in store) -> intermediate -> leaf, with chosen key types."""

    def __init__(self, root_kind, inter_kind, leaf_kind, tag="x"):
        self.rk, self.ik, self.lk = key(root_kind), key(inter_kind), key(leaf_kind)
        self.root = cert(f"Root {tag}", self.rk)
        self.inter = cert(f"Inter {tag}", self.ik, f"Root {tag}", self.rk)
        self.leaf = cert("example.com", self.lk, f"Inter {tag}", self.ik, ca=False,
                         sans=["example.com", "*.example.com"])


def record(chain, host="example.com", group="X25519MLKEM768"):
    return {"rank": 1, "domain": "example.com", "host": host, "time": NOW.isoformat(),
            "outcome": "ok", "tls_version": "TLSv1.3", "group": group,
            "chain": [base64.b64encode(c.public_bytes(Encoding.DER)).decode() for c in chain]}


class KeyTests(unittest.TestCase):
    def test_labels(self):
        h = Hierarchy("rsa", "p384", "p256")
        self.assertEqual(key_label(h.root), "RSA-2048")
        self.assertEqual(key_label(h.inter), "ECDSA P-384")
        self.assertEqual(key_label(h.leaf), "ECDSA P-256")
        self.assertTrue(is_p256(h.leaf))
        self.assertFalse(is_p256(h.inter))


class PathTests(unittest.TestCase):
    def test_p256_intermediate_is_affected(self):
        h = Hierarchy("p384", "p256", "p384")
        row = analyze_record(record([h.leaf, h.inter]), TrustStore([h.root]))
        self.assertEqual(row["outcome"], "ok")
        self.assertEqual(row["affected"], "yes")
        self.assertEqual(row["p256_ca_positions"], "intermediate")
        self.assertEqual(row["root_sent"], "no")

    def test_p256_root_not_sent_is_affected(self):
        h = Hierarchy("p256", "p384", "p384")
        row = analyze_record(record([h.leaf, h.inter]), TrustStore([h.root]))
        self.assertEqual(row["affected"], "yes")
        self.assertEqual(row["p256_ca_positions"], "root")
        self.assertEqual(row["root_key"], "ECDSA P-256")

    def test_p256_leaf_alone_is_not_affected(self):
        h = Hierarchy("rsa", "rsa", "p256")
        row = analyze_record(record([h.leaf, h.inter, h.root]), TrustStore([h.root]))
        self.assertEqual(row["affected"], "no")
        self.assertEqual(row["leaf_key"], "ECDSA P-256")
        self.assertEqual(row["root_sent"], "yes")

    def test_missing_intermediate_has_no_path(self):
        h = Hierarchy("p384", "p384", "p256")
        row = analyze_record(record([h.leaf]), TrustStore([h.root]))
        self.assertEqual(row["outcome"], "no_trusted_path")

    def test_root_not_in_store_has_no_path(self):
        h = Hierarchy("p384", "p384", "p256")
        other = Hierarchy("p384", "p384", "p256", tag="other")
        row = analyze_record(record([h.leaf, h.inter, h.root]), TrustStore([other.root]))
        self.assertEqual(row["outcome"], "no_trusted_path")

    def test_expired_site_certificate_has_no_path(self):
        h = Hierarchy("p384", "p256", "p384")
        old_leaf = cert("example.com", h.lk, "Inter x", h.ik, ca=False, sans=["example.com"],
                        not_after=NOW - dt.timedelta(days=1))
        row = analyze_record(record([old_leaf, h.inter]), TrustStore([h.root]))
        self.assertEqual(row["outcome"], "no_trusted_path")
        self.assertEqual(row["affected"], "")
        self.assertEqual(row["leaf_valid_at_scan"], "no")

    def test_expired_sent_intermediate_is_skipped(self):
        h = Hierarchy("p384", "p256", "p384")
        expired = cert("Inter x", h.ik, "Root x", h.rk, not_after=NOW - dt.timedelta(days=1))
        paths = build_paths(h.leaf, [expired], TrustStore([h.root]), NOW)
        self.assertEqual(paths, [])

    def test_cross_sign_is_flagged_as_alternative_path(self):
        # Root A (P-384) and root B (P-256) are both trusted; the server also sends
        # A cross-signed by B. Trusted-first ends at A; the path through B is an alternative.
        a = Hierarchy("p384", "p384", "p384", tag="A")
        bk = key("p256")
        b_root = cert("Root B", bk)
        a_by_b = cert("Root A", a.rk, "Root B", bk)
        store = TrustStore([a.root, b_root])
        row = analyze_record(record([a.leaf, a.inter, a_by_b]), store)
        self.assertEqual(row["affected"], "no")
        self.assertEqual(row["root_subject"], "Root A")
        self.assertEqual(row["p256_on_alternative_path"], "yes")
        self.assertEqual(row["paths_found"], 2)

    def test_p256_sent_off_path(self):
        h = Hierarchy("p384", "p384", "p384")
        stray = cert("Stray", key("p256"))
        row = analyze_record(record([h.leaf, h.inter, stray]), TrustStore([h.root]))
        self.assertEqual(row["affected"], "no")
        self.assertEqual(row["p256_sent_off_path"], "yes")


class HostnameTests(unittest.TestCase):
    def test_wildcards(self):
        h = Hierarchy("p384", "p384", "p256")
        self.assertTrue(hostname_matches(h.leaf, "example.com"))
        self.assertTrue(hostname_matches(h.leaf, "www.example.com"))
        self.assertFalse(hostname_matches(h.leaf, "a.b.example.com"))
        self.assertFalse(hostname_matches(h.leaf, "example.org"))


class OutputTests(unittest.TestCase):
    def test_failure_rows_and_summary(self):
        h = Hierarchy("p384", "p256", "p256")
        store = TrustStore([h.root], {"name": "test store"})
        rows = [
            analyze_record(record([h.leaf, h.inter]), store),
            analyze_record({**record([h.leaf, h.inter], group="X25519"), "rank": 2,
                            "domain": "b.com", "host": "b.com"}, store),
            analyze_record({"rank": 3, "domain": "c.com", "host": "www.c.com",
                            "outcome": "dns_error", "error": "nodename nor servname",
                            "first_attempt": {"host": "c.com", "outcome": "dns_error", "error": ""}},
                           store),
        ]
        s = summarize(rows, store, {"python": "3.15"}, {"list_id": "TEST", "top": 3})
        self.assertEqual(s["denominator_ok_sites"], 2)
        self.assertEqual(s["affected"], 2)
        self.assertEqual(s["hybrid_x25519mlkem768"], 1)
        self.assertEqual(s["outcomes"]["dns_error"], 1)
        # synthetic leaves expire NOW + 365 days, after the distrust date
        self.assertEqual(s["affected_cert_valid_past_distrust"], 2)
        self.assertEqual(s["affected_cert_expires_before_distrust"], 0)
        self.assertEqual(rows[1]["hostname_match"], "no")  # host b.com vs example.com SANs
        md = summary_markdown(s)
        self.assertIn("| **Affected: an ECDSA P-256 CA key on the path** | 2 | 100.0% |", md)
        self.assertIn("| **Negotiated X25519MLKEM768** | 1 | 50.0% |", md)


class TextprotoTests(unittest.TestCase):
    def test_only_trust_anchor_blocks(self):
        a, b = "a" * 64, "b" * 64
        text = (f'trust_anchors {{\n  sha256_hex: "{a}"\n  constraints: {{\n'
                f'    sct_not_after_sec: 1\n  }}\n}}\n\nadditional_certs {{\n'
                f'  sha256_hex: "{b}"\n}}\n')
        self.assertEqual(_anchor_hashes(text), [a])


if __name__ == "__main__":
    unittest.main()
