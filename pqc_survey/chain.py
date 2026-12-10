"""Certificate key types and certification path building.

Paths are built offline, after the handshake, from the site certificate through the
certificates the server sent to a root in a pinned trust store. The search is
"trusted first", like OpenSSL's default: at each step a trust-store root that issued the
current certificate ends the path; otherwise the sent certificates are tried in the order
the server sent them. The first path found is the primary path; every other valid path
is kept so cross-signed alternatives can be flagged.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

CURVE_NAMES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
MAX_DEPTH = 8
MAX_PATHS = 32


def key_info(cert: x509.Certificate) -> tuple[str, str]:
    """Return (algorithm, detail), e.g. ("ECDSA", "P-256") or ("RSA", "2048")."""
    try:
        key = cert.public_key()
    except Exception:
        return ("other", cert.public_key_algorithm_oid.dotted_string)
    if isinstance(key, rsa.RSAPublicKey):
        return ("RSA", str(key.key_size))
    if isinstance(key, ec.EllipticCurvePublicKey):
        return ("ECDSA", CURVE_NAMES.get(key.curve.name, key.curve.name))
    if isinstance(key, ed25519.Ed25519PublicKey):
        return ("Ed25519", "")
    if isinstance(key, ed448.Ed448PublicKey):
        return ("Ed448", "")
    if isinstance(key, dsa.DSAPublicKey):
        return ("DSA", str(key.key_size))
    return ("other", cert.public_key_algorithm_oid.dotted_string)


def key_label(cert: x509.Certificate) -> str:
    alg, detail = key_info(cert)
    if alg == "RSA":
        return f"RSA-{detail}"
    return f"{alg} {detail}".strip()


def is_p256(cert: x509.Certificate) -> bool:
    return key_info(cert) == ("ECDSA", "P-256")


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def identity(cert: x509.Certificate) -> tuple[bytes, bytes]:
    """Subject name and public key: two certificates with the same identity are the same CA."""
    try:
        spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except Exception:
        spki = cert.fingerprint(hashes.SHA256())
    return (cert.subject.public_bytes(), spki)


def short_name(name: x509.Name) -> str:
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATIONAL_UNIT_NAME, NameOID.ORGANIZATION_NAME):
        attrs = name.get_attributes_for_oid(oid)
        if attrs:
            value = attrs[0].value
            org = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
            if oid == NameOID.COMMON_NAME and org and org[0].value not in value:
                return f"{value} ({org[0].value})"
            return str(value)
    return name.rfc4514_string() or "(empty name)"


def valid_at(cert: x509.Certificate, when: dt.datetime) -> bool:
    return cert.not_valid_before_utc <= when <= cert.not_valid_after_utc


def hostname_matches(cert: x509.Certificate, host: str) -> bool | None:
    """dNSName match from the subjectAltName, with a single-label wildcard, as browsers do.

    None when the certificate's extensions cannot be parsed.
    """
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False
    except ValueError:
        return None
    host = host.lower().rstrip(".")
    for name in san.get_values_for_type(x509.DNSName):
        name = name.lower().rstrip(".")
        if name == host:
            return True
        if name.startswith("*.") and "." in host:
            if host.split(".", 1)[1] == name[2:]:
                return True
    return False


@dataclass
class TrustStore:
    """Trust anchors (roots) plus a description of where they came from."""

    anchors: list[x509.Certificate]
    source: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._by_subject: dict[bytes, list[x509.Certificate]] = {}
        self._identities = set()
        for cert in self.anchors:
            self._by_subject.setdefault(cert.subject.public_bytes(), []).append(cert)
            self._identities.add(identity(cert))

    def issuers_of(self, cert: x509.Certificate) -> list[x509.Certificate]:
        return self._by_subject.get(cert.issuer.public_bytes(), [])

    def contains(self, cert: x509.Certificate) -> bool:
        return identity(cert) in self._identities


def _issued_by(child: x509.Certificate, parent: x509.Certificate, cache: dict) -> bool:
    key = (fingerprint(child), fingerprint(parent))
    if key not in cache:
        try:
            child.verify_directly_issued_by(parent)
            cache[key] = True
        except Exception:
            cache[key] = False
    return cache[key]


@dataclass
class PathCert:
    cert: x509.Certificate
    source: str  # "sent" or "store"


def build_paths(
    leaf: x509.Certificate,
    sent: list[x509.Certificate],
    store: TrustStore,
    when: dt.datetime,
) -> list[list[PathCert]]:
    """All certification paths from leaf to a store root, primary (trusted-first) path first.

    Each path lists the CA certificates above the leaf, ending with the store root.
    Sent CA certificates must be valid at `when`; roots are not checked for expiry,
    matching how browsers treat trust anchors by default.
    """
    cache: dict = {}
    paths: list[list[PathCert]] = []
    candidates = [c for c in sent if valid_at(c, when)]

    def extend(current: x509.Certificate, path: list[PathCert], seen: set[str]) -> None:
        if len(paths) >= MAX_PATHS or len(path) >= MAX_DEPTH:
            return
        for root in store.issuers_of(current):
            if _issued_by(current, root, cache):
                paths.append(path + [PathCert(root, "store")])
                if len(paths) >= MAX_PATHS:
                    return
        for cand in candidates:
            fp = fingerprint(cand)
            if fp in seen:
                continue
            if cand.issuer == cand.subject:
                continue  # a sent self-signed root is reached through the store above, or not at all
            if _issued_by(current, cand, cache):
                extend(cand, path + [PathCert(cand, "sent")], seen | {fp})

    extend(leaf, [], {fingerprint(leaf)})
    return paths
