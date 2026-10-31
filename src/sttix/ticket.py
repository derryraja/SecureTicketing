"""Ticket data model and wire format.

A ticket travels as a QR code holding the text ``STX1:<base45>``. The Base45
payload is a CBOR array called the *envelope*::

    [version, alg, sig_kid, sym_kid, header, nonce, ciphertext, mac, signature]

* ``header``      public fields the gate needs (integer keys keep it compact)
* ``ciphertext``  private fields, encrypted with AES-256-GCM
* ``mac``         HMAC-SHA-256 over everything before it
* ``signature``   RSA-PSS or ECDSA over everything before it, including the MAC

Integer map keys and CBOR keep the QR small enough to scan from a phone screen.
Base45 (RFC 9285) is used because QR alphanumeric mode stores it efficiently.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any

import base45
import cbor2

QR_PREFIX = "STX1:"
FORMAT_VERSION = 1
SUPPORTED_VERSIONS = frozenset({FORMAT_VERSION})

# Hard cap on what a gate will even try to parse (defence against resource abuse).
MAX_QR_CHARS = 2_000


class Product(enum.IntEnum):
    SINGLE = 1
    RETURN = 2
    DAY_PASS = 3

    @property
    def journeys_allowed(self) -> int:
        """Number of entries allowed; 0 means unlimited within validity."""
        return {Product.SINGLE: 1, Product.RETURN: 2, Product.DAY_PASS: 0}[self]


class SigAlg(enum.IntEnum):
    RSA_PSS_3072_SHA256 = 1
    ECDSA_P256_SHA256 = 2


# Compact integer keys for the public header.
_H_TICKET_ID = 1
_H_OPERATOR = 2
_H_PRODUCT = 3
_H_ORIGIN = 4
_H_DEST = 5
_H_VALID_FROM = 6
_H_VALID_TO = 7
_H_FARE = 8
_H_ISSUED_AT = 9

_P_PAYMENT_REF = 1
_P_CONCESSION = 2


@dataclass(frozen=True)
class Ticket:
    """Decoded ticket contents (public and private fields)."""

    ticket_id: bytes  # 16 random bytes
    operator_id: str
    product: Product
    origin_zone: str
    dest_zone: str
    valid_from: int  # Unix seconds
    valid_to: int
    fare_minor: int  # fare in minor currency units (e.g. paise)
    issued_at: int
    payment_ref: str = ""
    concession: str = ""

    @property
    def ticket_id_hex(self) -> str:
        return self.ticket_id.hex()

    def public_header(self) -> dict[int, Any]:
        return {
            _H_TICKET_ID: self.ticket_id,
            _H_OPERATOR: self.operator_id,
            _H_PRODUCT: int(self.product),
            _H_ORIGIN: self.origin_zone,
            _H_DEST: self.dest_zone,
            _H_VALID_FROM: self.valid_from,
            _H_VALID_TO: self.valid_to,
            _H_FARE: self.fare_minor,
            _H_ISSUED_AT: self.issued_at,
        }

    def private_fields(self) -> dict[int, Any]:
        return {_P_PAYMENT_REF: self.payment_ref, _P_CONCESSION: self.concession}

    @classmethod
    def from_parts(cls, header: dict[int, Any], private: dict[int, Any]) -> Ticket:
        """Rebuild a ticket from decoded parts, validating every type strictly."""
        try:
            tid = header[_H_TICKET_ID]
            if not isinstance(tid, bytes) or len(tid) != 16:
                raise ValueError("ticket_id must be 16 bytes")
            str_fields = (header[_H_OPERATOR], header[_H_ORIGIN], header[_H_DEST])
            if not all(isinstance(v, str) and 0 < len(v) <= 32 for v in str_fields):
                raise ValueError("bad string field")
            int_fields = (header[_H_VALID_FROM], header[_H_VALID_TO], header[_H_FARE], header[_H_ISSUED_AT])
            if not all(type(v) is int and v >= 0 for v in int_fields):
                raise ValueError("bad integer field")
            pay = private.get(_P_PAYMENT_REF, "")
            conc = private.get(_P_CONCESSION, "")
            if not isinstance(pay, str) or not isinstance(conc, str):
                raise ValueError("bad private field")
            return cls(
                ticket_id=tid,
                operator_id=header[_H_OPERATOR],
                product=Product(header[_H_PRODUCT]),
                origin_zone=header[_H_ORIGIN],
                dest_zone=header[_H_DEST],
                valid_from=header[_H_VALID_FROM],
                valid_to=header[_H_VALID_TO],
                fare_minor=header[_H_FARE],
                issued_at=header[_H_ISSUED_AT],
                payment_ref=pay,
                concession=conc,
            )
        except (KeyError, TypeError) as exc:
            raise ValueError(f"malformed ticket fields: {exc}") from exc


@dataclass
class Envelope:
    """The signed, encrypted container that is encoded into the QR."""

    version: int
    alg: int
    sig_kid: bytes  # identifies the operator certificate
    sym_kid: int  # identifies the symmetric key generation (for rotation)
    header: dict[int, Any]
    nonce: bytes
    ciphertext: bytes
    mac: bytes = b""
    signature: bytes = b""
    _extra: list[Any] = field(default_factory=list, repr=False)

    # -- canonical byte strings that the MAC and signature cover ------------
    def aad(self) -> bytes:
        """Associated data for AES-GCM: binds the public header to the ciphertext."""
        return cbor2.dumps([self.version, self.alg, self.sig_kid, self.sym_kid, self.header], canonical=True)

    def mac_input(self) -> bytes:
        return cbor2.dumps(
            [self.version, self.alg, self.sig_kid, self.sym_kid, self.header, self.nonce, self.ciphertext],
            canonical=True,
        )

    def sig_input(self) -> bytes:
        return cbor2.dumps(
            [self.version, self.alg, self.sig_kid, self.sym_kid, self.header, self.nonce, self.ciphertext, self.mac],
            canonical=True,
        )

    # -- serialisation ------------------------------------------------------
    def to_cbor(self) -> bytes:
        return cbor2.dumps(
            [
                self.version,
                self.alg,
                self.sig_kid,
                self.sym_kid,
                self.header,
                self.nonce,
                self.ciphertext,
                self.mac,
                self.signature,
            ],
            canonical=True,
        )

    def to_qr_text(self) -> str:
        return QR_PREFIX + base45.b45encode(self.to_cbor()).decode("ascii")

    @classmethod
    def from_qr_text(cls, text: str) -> Envelope:
        """Parse untrusted QR text. Raises ValueError on anything unexpected."""
        if not isinstance(text, str) or len(text) > MAX_QR_CHARS:
            raise ValueError("payload too large or not text")
        text = text.strip()
        if not text.startswith(QR_PREFIX):
            raise ValueError("unknown QR prefix")
        try:
            raw = base45.b45decode(text[len(QR_PREFIX) :])
            obj = cbor2.loads(raw)
        except Exception as exc:  # decoding libraries raise many types
            raise ValueError(f"undecodable payload: {exc}") from exc
        # Reject non-canonical encodings: one ticket must have exactly one byte form,
        # so nobody can create look-alike variants that bypass simple deny-lists.
        if cbor2.dumps(obj, canonical=True) != raw:
            raise ValueError("non-canonical encoding")
        if not isinstance(obj, list) or len(obj) != 9:
            raise ValueError("envelope must be a 9-element array")
        version, alg, sig_kid, sym_kid, header, nonce, ct, mac, sig = obj
        if type(version) is not int or type(alg) is not int or type(sym_kid) is not int:
            raise ValueError("bad envelope integers")
        if not all(isinstance(b, bytes) for b in (sig_kid, nonce, ct, mac, sig)):
            raise ValueError("bad envelope byte fields")
        if not isinstance(header, dict) or not all(type(k) is int for k in header):
            raise ValueError("bad header")
        return cls(version, alg, sig_kid, sym_kid, header, nonce, ct, mac, sig)

    @property
    def operator_hint(self) -> str | None:
        """Operator named in the (not yet authenticated) header, used only for key lookup."""
        op = self.header.get(_H_OPERATOR)
        return op if isinstance(op, str) else None
