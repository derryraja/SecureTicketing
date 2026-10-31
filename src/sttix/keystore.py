"""Key storage for the demo, on disk or in memory.

On disk, everything lives in a local ``.sttix/`` folder that is git-ignored.
Private keys are written with owner-only permissions. In production these
would sit in an HSM or secure element instead; see docs/THREAT_MODEL.md.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import crypto, pki
from .issuer import Issuer
from .ticket import SigAlg

DEFAULT_DIR = Path(".sttix")


@dataclass
class Network:
    """A root CA plus one or more operators: everything needed to run a demo."""

    root_key: crypto.PrivateKey
    trust: pki.TrustStore
    issuers: dict[str, Issuer] = field(default_factory=dict)

    @property
    def master_secrets(self) -> dict[str, bytes]:
        return {op: iss.master_secret for op, iss in self.issuers.items()}

    def add_operator(self, operator_id: str, alg: SigAlg) -> Issuer:
        key, cert = pki.issue_operator_cert(self.root_key, self.trust.root, operator_id, alg)
        self.trust.add_operator_cert(cert)
        issuer = Issuer(operator_id, key, cert, os.urandom(32))
        self.issuers[operator_id] = issuer
        return issuer


def new_network(alg: SigAlg = SigAlg.RSA_PSS_3072_SHA256, operators: tuple[str, ...] = ("METRO1",)) -> Network:
    root_key, root_cert = pki.create_root_ca(alg)
    net = Network(root_key, pki.TrustStore(root_cert))
    for op in operators:
        net.add_operator(op, alg)
    return net


# --- on-disk persistence ---------------------------------------------------
def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def _key_pem(key: crypto.PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def save(net: Network, root: Path = DEFAULT_DIR) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / ".gitignore").write_text("*\n")  # belt and braces: never commit keys
    _write_private(root / "root_key.pem", _key_pem(net.root_key))
    (root / "root_cert.pem").write_bytes(net.trust.root.public_bytes(serialization.Encoding.PEM))
    for op, iss in net.issuers.items():
        d = root / "operators" / op
        _write_private(d / "signing_key.pem", _key_pem(iss.signing_key))
        _write_private(d / "master.secret", iss.master_secret)
        (d / "cert.pem").write_bytes(iss.certificate.public_bytes(serialization.Encoding.PEM))
    save_revocations(net.trust.revocations, root)


def save_revocations(rev: pki.RevocationList, root: Path = DEFAULT_DIR) -> None:
    data = {"cert_kids": sorted(k.hex() for k in rev.cert_kids), "ticket_ids": sorted(t.hex() for t in rev.ticket_ids)}
    (root / "revocations.json").write_text(json.dumps(data, indent=2))


def load(root: Path = DEFAULT_DIR) -> Network:
    if not (root / "root_cert.pem").exists():
        raise FileNotFoundError(f"no key store in {root}; run `sttix init` first")
    root_key = serialization.load_pem_private_key((root / "root_key.pem").read_bytes(), None)
    root_cert = x509.load_pem_x509_certificate((root / "root_cert.pem").read_bytes())
    trust = pki.TrustStore(root_cert)
    rev_file = root / "revocations.json"
    if rev_file.exists():
        data = json.loads(rev_file.read_text())
        trust.revocations.cert_kids = {bytes.fromhex(k) for k in data.get("cert_kids", [])}
        trust.revocations.ticket_ids = {bytes.fromhex(t) for t in data.get("ticket_ids", [])}
    net = Network(root_key, trust)  # type: ignore[arg-type]
    ops_dir = root / "operators"
    for d in sorted(ops_dir.iterdir()) if ops_dir.exists() else []:
        cert = x509.load_pem_x509_certificate((d / "cert.pem").read_bytes())
        key = serialization.load_pem_private_key((d / "signing_key.pem").read_bytes(), None)
        trust.add_operator_cert(cert)
        net.issuers[d.name] = Issuer(d.name, key, cert, (d / "master.secret").read_bytes())  # type: ignore[arg-type]
    return net
