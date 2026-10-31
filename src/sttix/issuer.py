"""Ticket issuer: builds, encrypts, MACs and signs tickets."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass

import cbor2
from cryptography import x509

from . import crypto
from .pki import kid_of, operator_of
from .ticket import FORMAT_VERSION, Envelope, Product, Ticket


@dataclass
class Issuer:
    operator_id: str
    signing_key: crypto.PrivateKey
    certificate: x509.Certificate
    master_secret: bytes
    key_generation: int = 1

    def __post_init__(self) -> None:
        if operator_of(self.certificate) != self.operator_id:
            raise ValueError("certificate does not belong to this operator")
        self.alg = crypto.alg_for_key(self.signing_key)
        self.sig_kid = kid_of(self.certificate)

    def new_ticket(
        self,
        product: Product,
        origin_zone: str,
        dest_zone: str,
        fare_minor: int,
        valid_seconds: int = 2 * 3600,
        payment_ref: str = "",
        concession: str = "",
        now: int | None = None,
    ) -> Ticket:
        t = int(time.time()) if now is None else now
        return Ticket(
            ticket_id=os.urandom(16),
            operator_id=self.operator_id,
            product=product,
            origin_zone=origin_zone,
            dest_zone=dest_zone,
            valid_from=t,
            valid_to=t + valid_seconds,
            fare_minor=fare_minor,
            issued_at=t,
            payment_ref=payment_ref,
            concession=concession,
        )

    def seal(self, ticket: Ticket) -> Envelope:
        """Encrypt → MAC → sign. Returns the envelope ready for QR encoding."""
        if ticket.operator_id != self.operator_id:
            raise ValueError("ticket belongs to another operator")
        aes_key, hmac_key = crypto.derive_keys(self.master_secret, self.operator_id, self.key_generation)
        env = Envelope(
            version=FORMAT_VERSION,
            alg=int(self.alg),
            sig_kid=self.sig_kid,
            sym_kid=self.key_generation,
            header=ticket.public_header(),
            nonce=b"",
            ciphertext=b"",
        )
        plaintext = cbor2.dumps(ticket.private_fields(), canonical=True)
        env.nonce, env.ciphertext = crypto.encrypt(aes_key, plaintext, env.aad())
        env.mac = crypto.mac(hmac_key, env.mac_input())
        env.signature = crypto.sign(self.signing_key, env.sig_input())
        return env

    def issue(self, *args: object, **kwargs: object) -> tuple[Ticket, str]:
        """Convenience: create a ticket and return it with its QR text."""
        ticket = self.new_ticket(*args, **kwargs)  # type: ignore[arg-type]
        return ticket, self.seal(ticket).to_qr_text()
