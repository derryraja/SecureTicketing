"""A deliberately small public key infrastructure (PKI).

* A **root CA** (offline in real life) signs one certificate per operator.
* Gates are provisioned with the root certificate and the operator certificates,
  so no certificate has to fit inside the QR code.
* Tickets name their signing certificate by ``sig_kid``: the first 8 bytes of
  the SHA-256 fingerprint of that certificate.
* A revocation list blocks compromised operator certificates and individual tickets.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

from . import crypto
from .ticket import SigAlg

KID_BYTES = 8


def kid_of(cert: x509.Certificate) -> bytes:
    return cert.fingerprint(hashes.SHA256())[:KID_BYTES]


def _name(cn: str, org: str = "sttix demo") -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def create_root_ca(alg: SigAlg, days: int = 3650) -> tuple[crypto.PrivateKey, x509.Certificate]:
    key = crypto.generate_signing_key(alg)
    name = _name("sttix Root CA")
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - dt.timedelta(minutes=5))
        .not_valid_after(_now() + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .sign(key, hashes.SHA256(), rsa_padding=_pss_if_rsa(key))
    )
    return key, cert


def issue_operator_cert(
    ca_key: crypto.PrivateKey,
    ca_cert: x509.Certificate,
    operator_id: str,
    alg: SigAlg,
    days: int = 365,
    not_before: dt.datetime | None = None,
) -> tuple[crypto.PrivateKey, x509.Certificate]:
    key = crypto.generate_signing_key(alg)
    start = not_before or (_now() - dt.timedelta(minutes=5))
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(operator_id))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .sign(ca_key, hashes.SHA256(), rsa_padding=_pss_if_rsa(ca_key))
    )
    return key, cert


def _pss_if_rsa(key: crypto.PrivateKey) -> padding.PSS | None:
    if isinstance(key, rsa.RSAPrivateKey):
        return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    return None


def operator_of(cert: x509.Certificate) -> str:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    value = attrs[0].value if attrs else ""
    return value if isinstance(value, str) else value.decode()


def _verify_issued_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
    try:
        pub = parent.public_key()
        sig_params = child.signature_algorithm_parameters
        if isinstance(pub, rsa.RSAPublicKey):
            if not isinstance(sig_params, padding.PSS):
                return False  # this PKI only accepts RSA-PSS certificate signatures
            pub.verify(child.signature, child.tbs_certificate_bytes, sig_params, hashes.SHA256())
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
        else:
            return False
        return child.issuer == parent.subject
    except Exception:
        return False


@dataclass
class RevocationList:
    """Revoked operator certificates (by kid) and revoked tickets (by ticket ID)."""

    cert_kids: set[bytes] = field(default_factory=set)
    ticket_ids: set[bytes] = field(default_factory=set)


@dataclass
class TrustStore:
    """What a gate is provisioned with: the root, operator certs and revocations."""

    root: x509.Certificate
    operator_certs: dict[bytes, x509.Certificate] = field(default_factory=dict)
    revocations: RevocationList = field(default_factory=RevocationList)

    def add_operator_cert(self, cert: x509.Certificate) -> None:
        self.operator_certs[kid_of(cert)] = cert

    def check_cert(self, kid: bytes, at: dt.datetime) -> tuple[x509.Certificate | None, str]:
        """Return (certificate, "") if usable, otherwise (None, reason)."""
        cert = self.operator_certs.get(kid)
        if cert is None:
            return None, "UNKNOWN_KEY"
        if kid in self.revocations.cert_kids:
            return None, "CERT_REVOKED"
        if not _verify_issued_by(cert, self.root):
            return None, "CERT_INVALID"
        if not (cert.not_valid_before_utc <= at <= cert.not_valid_after_utc):
            return None, "CERT_EXPIRED"
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        if bc.ca:
            return None, "CERT_INVALID"
        return cert, ""
