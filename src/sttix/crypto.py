"""Cryptographic primitives, kept in one small module so they are easy to audit.

* AES-256-GCM            confidentiality + integrity of private fields (FIPS 197, SP 800-38D)
* HMAC-SHA-256           fast integrity check with an operator-shared key (RFC 2104, RFC 6234)
* HKDF-SHA-256           derives versioned AES/HMAC keys from a master secret (RFC 5869)
* RSA-PSS / ECDSA        digital signatures for issuer authenticity (RFC 8017, FIPS 186-5)

Only the ``cryptography`` library is used: no home-made primitives.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import TypeAlias, Union

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .ticket import SigAlg

AES_KEY_BYTES = 32  # AES-256
HMAC_KEY_BYTES = 32
NONCE_BYTES = 12  # 96-bit GCM nonce
MAC_BYTES = 32  # full HMAC-SHA-256 tag, no truncation
RSA_BITS = 3072

PrivateKey: TypeAlias = Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey]  # noqa: UP007
PublicKey: TypeAlias = Union[rsa.RSAPublicKey, ec.EllipticCurvePublicKey]  # noqa: UP007


# --- symmetric keys --------------------------------------------------------
def derive_keys(master_secret: bytes, operator_id: str, generation: int) -> tuple[bytes, bytes]:
    """Derive (aes_key, hmac_key) for one operator and key generation.

    Separate ``info`` labels guarantee the AES and HMAC keys are independent,
    and bumping ``generation`` rotates both without changing the master secret.
    """
    if len(master_secret) < 32:
        raise ValueError("master secret must be at least 256 bits")

    def _hkdf(label: str) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"sttix|{operator_id}|gen{generation}|{label}".encode(),
        ).derive(master_secret)

    return _hkdf("aes-256-gcm"), _hkdf("hmac-sha-256")


def encrypt(aes_key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """AES-256-GCM encrypt. A fresh random 96-bit nonce is used for every ticket."""
    nonce = os.urandom(NONCE_BYTES)
    return nonce, AESGCM(aes_key).encrypt(nonce, plaintext, aad)


def decrypt(aes_key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """AES-256-GCM decrypt. Raises ValueError if the tag does not verify."""
    if len(nonce) != NONCE_BYTES:
        raise ValueError("bad nonce length")
    try:
        return AESGCM(aes_key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise ValueError("decryption failed") from exc


def mac(hmac_key: bytes, data: bytes) -> bytes:
    return hmac.new(hmac_key, data, hashlib.sha256).digest()


def mac_ok(hmac_key: bytes, data: bytes, tag: bytes) -> bool:
    """Constant-time comparison so response timing reveals nothing about the tag."""
    return hmac.compare_digest(mac(hmac_key, data), tag)


# --- signatures ------------------------------------------------------------
def generate_signing_key(alg: SigAlg) -> PrivateKey:
    if alg is SigAlg.RSA_PSS_3072_SHA256:
        return rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)
    if alg is SigAlg.ECDSA_P256_SHA256:
        return ec.generate_private_key(ec.SECP256R1())
    raise ValueError(f"unsupported algorithm {alg!r}")


def alg_for_key(key: PrivateKey | PublicKey) -> SigAlg:
    """Map a key to the only algorithm it may be used with (prevents algorithm confusion)."""
    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        if key.key_size < RSA_BITS:
            raise ValueError("RSA key too short")
        return SigAlg.RSA_PSS_3072_SHA256
    if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        if not isinstance(key.curve, ec.SECP256R1):
            raise ValueError("unsupported curve")
        return SigAlg.ECDSA_P256_SHA256
    raise ValueError("unsupported key type")


_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def sign(key: PrivateKey, data: bytes) -> bytes:
    if isinstance(key, rsa.RSAPrivateKey):
        return key.sign(data, _PSS, hashes.SHA256())
    return key.sign(data, ec.ECDSA(hashes.SHA256()))


def verify(key: PublicKey, alg: SigAlg, data: bytes, signature: bytes) -> bool:
    try:
        if alg_for_key(key) is not alg:
            return False
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, data, _PSS, hashes.SHA256())
        else:
            key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False
