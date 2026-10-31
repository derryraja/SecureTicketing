"""Attack suite: each attack tries to get a gate to open when it should not.

Every attack declares the rejection reason the gate *should* give. The suite
passes only if the gate rejects with exactly that reason, so it also proves
which layer of defence stopped the attack.

Two attacker profiles are modelled:

* **outsider**  has only a genuine ticket or screenshot (no keys).
* **insider**   has extracted the symmetric master secret from a gate or
                validator (gates are physically exposed, so assume this can
                happen). They still do not have an operator's signing key.
"""

from __future__ import annotations

import copy
import os
import random
from collections.abc import Callable
from dataclasses import dataclass

import base45
import cbor2

from . import crypto, pki
from .gate import Decision, Direction, Gate, JourneyStore, Reason
from .issuer import Issuer
from .keystore import Network, new_network
from .ticket import Envelope, Product, SigAlg

H_FARE, H_OPERATOR, H_DEST = 8, 2, 5


@dataclass
class Ctx:
    net: Network
    alg: SigAlg

    @property
    def issuer(self) -> Issuer:
        return self.net.issuers["METRO1"]

    def gate(
        self,
        zone: str = "Z1",
        direction: Direction = Direction.ENTRY,
        store: JourneyStore | None = None,
        gate_id: str = "G1",
        **kw: object,
    ) -> Gate:
        return Gate(gate_id, zone, direction, self.net.trust, self.net.master_secrets, store or JourneyStore(), **kw)  # type: ignore[arg-type]

    def ticket(self, **kw: object) -> Envelope:
        args: dict[str, object] = {
            "product": Product.SINGLE,
            "origin_zone": "Z1",
            "dest_zone": "Z3",
            "fare_minor": 4000,
        }
        args.update(kw)
        return self.issuer.seal(self.issuer.new_ticket(**args))  # type: ignore[arg-type]

    def remac(self, env: Envelope, operator: str = "METRO1") -> None:
        """Insider capability: recompute the HMAC with a stolen master secret."""
        _, hmac_key = crypto.derive_keys(self.net.master_secrets[operator], operator, env.sym_kid)
        env.mac = crypto.mac(hmac_key, env.mac_input())


@dataclass(frozen=True)
class Attack:
    name: str
    attacker: str  # "outsider" or "insider"
    stride: str  # STRIDE category
    description: str
    expected: Reason
    run: Callable[[Ctx], Decision]


ATTACKS: list[Attack] = []


def attack(
    name: str, attacker: str, stride: str, expected: Reason, description: str
) -> Callable[[Callable[[Ctx], Decision]], Callable[[Ctx], Decision]]:
    def deco(fn: Callable[[Ctx], Decision]) -> Callable[[Ctx], Decision]:
        ATTACKS.append(Attack(name, attacker, stride, description, expected, fn))
        return fn

    return deco


# --- tampering -------------------------------------------------------------
@attack("tamper-fare", "outsider", "Tampering", Reason.BAD_MAC, "Edit the fare in a genuine ticket to make it cheaper")
def _(c: Ctx) -> Decision:
    env = c.ticket()
    env.header[H_FARE] = 1
    return c.gate().scan(env.to_qr_text())


@attack(
    "tamper-zone", "outsider", "Tampering", Reason.BAD_MAC, "Change the destination zone to travel further than paid"
)
def _(c: Ctx) -> Decision:
    env = c.ticket()
    env.header[H_DEST] = "Z9"
    return c.gate().scan(env.to_qr_text())


@attack("tamper-ciphertext", "outsider", "Tampering", Reason.BAD_MAC, "Flip one bit in the encrypted private fields")
def _(c: Ctx) -> Decision:
    env = c.ticket()
    env.ciphertext = bytes([env.ciphertext[0] ^ 1]) + env.ciphertext[1:]
    return c.gate().scan(env.to_qr_text())


@attack(
    "insider-tamper-fare",
    "insider",
    "Tampering",
    Reason.BAD_SIGNATURE,
    "Edit the fare and recompute the HMAC with a key stolen from a gate",
)
def _(c: Ctx) -> Decision:
    env = c.ticket()
    env.header[H_FARE] = 1
    c.remac(env)
    return c.gate().scan(env.to_qr_text())


# --- forgery / spoofing ----------------------------------------------------
@attack(
    "forge-random", "outsider", "Spoofing", Reason.BAD_MAC, "Build a ticket from scratch with random MAC and signature"
)
def _(c: Ctx) -> Decision:
    env = c.ticket()
    env.mac, env.signature = os.urandom(32), os.urandom(len(env.signature))
    return c.gate().scan(env.to_qr_text())


@attack(
    "insider-forge",
    "insider",
    "Spoofing",
    Reason.BAD_SIGNATURE,
    "Forge a whole ticket with stolen symmetric keys, signed with the attacker's own key",
)
def _(c: Ctx) -> Decision:
    env = c.ticket()
    env.header[1] = os.urandom(16)  # brand-new ticket ID
    c.remac(env)
    env.signature = crypto.sign(crypto.generate_signing_key(c.alg), env.sig_input())
    return c.gate().scan(env.to_qr_text())


@attack(
    "rogue-ca-cert",
    "insider",
    "Spoofing",
    Reason.CERT_INVALID,
    "Sneak a certificate from the attacker's own CA into a gate's trust store",
)
def _(c: Ctx) -> Decision:
    rogue_ca_key, rogue_ca = pki.create_root_ca(c.alg)
    key, cert = pki.issue_operator_cert(rogue_ca_key, rogue_ca, "METRO1", c.alg)
    evil = Issuer("METRO1", key, cert, c.issuer.master_secret)
    gate = c.gate()
    gate.trust = copy.copy(c.net.trust)
    gate.trust.operator_certs = dict(c.net.trust.operator_certs)
    gate.trust.add_operator_cert(cert)  # misconfigured / compromised provisioning
    return gate.scan(evil.seal(evil.new_ticket(Product.DAY_PASS, "Z1", "Z9", 0)).to_qr_text())


@attack(
    "cross-operator",
    "insider",
    "Spoofing",
    Reason.OPERATOR_MISMATCH,
    "Operator B signs a ticket claiming to be from operator A",
)
def _(c: Ctx) -> Decision:
    b = c.net.issuers.get("METRO2") or c.net.add_operator("METRO2", c.alg)
    env = b.seal(b.new_ticket(Product.SINGLE, "Z1", "Z3", 4000))
    env.header[H_OPERATOR] = "METRO1"
    # re-encrypt and re-MAC under METRO1's stolen keys so only the cert check remains
    aes, _ = crypto.derive_keys(c.net.master_secrets["METRO1"], "METRO1", env.sym_kid)
    env.nonce, env.ciphertext = crypto.encrypt(aes, cbor2.dumps({1: "", 2: ""}), env.aad())
    c.remac(env)
    env.signature = crypto.sign(b.signing_key, env.sig_input())
    return c.gate().scan(env.to_qr_text())


# --- replay / reuse --------------------------------------------------------
@attack(
    "replay-same-gate",
    "outsider",
    "Repudiation / fraud",
    Reason.PASSBACK,
    "Scan the same ticket twice to let a second person in",
)
def _(c: Ctx) -> Decision:
    qr = c.ticket().to_qr_text()
    g = c.gate()
    g.scan(qr)
    return g.scan(qr)


@attack(
    "clone-second-gate",
    "outsider",
    "Repudiation / fraud",
    Reason.PASSBACK,
    "Share a screenshot so a friend uses it at the next gate",
)
def _(c: Ctx) -> Decision:
    qr = c.ticket().to_qr_text()
    store = JourneyStore()
    c.gate(store=store, gate_id="G1").scan(qr)
    return c.gate(store=store, gate_id="G2").scan(qr)


@attack(
    "reuse-after-exit",
    "outsider",
    "Repudiation / fraud",
    Reason.JOURNEYS_EXHAUSTED,
    "Complete a single journey, then try to use the ticket again",
)
def _(c: Ctx) -> Decision:
    qr = c.ticket().to_qr_text()
    store = JourneyStore()
    c.gate(store=store).scan(qr)
    c.gate("Z3", Direction.EXIT, store, "X1").scan(qr)
    return c.gate(store=store).scan(qr)


@attack(
    "exit-without-entry",
    "outsider",
    "Repudiation / fraud",
    Reason.NOT_ENTERED,
    "Tailgate through entry, then try to exit with an unused ticket",
)
def _(c: Ctx) -> Decision:
    return c.gate("Z3", Direction.EXIT).scan(c.ticket().to_qr_text())


@attack(
    "over-ride", "outsider", "Fare evasion", Reason.EXCESS_FARE, "Travel beyond the paid destination and exit there"
)
def _(c: Ctx) -> Decision:
    qr = c.ticket().to_qr_text()
    store = JourneyStore()
    c.gate(store=store).scan(qr)
    return c.gate("Z7", Direction.EXIT, store, "X7").scan(qr)


# --- time and lifecycle ----------------------------------------------------
@attack("expired-ticket", "outsider", "Fare evasion", Reason.EXPIRED, "Use a ticket after its validity window")
def _(c: Ctx) -> Decision:
    qr = c.ticket(valid_seconds=60).to_qr_text()
    real = c.gate().clock
    return c.gate(clock=lambda: real() + 3600).scan(qr)


@attack(
    "not-yet-valid",
    "outsider",
    "Fare evasion",
    Reason.NOT_YET_VALID,
    "Use a ticket dated in the future (e.g. tomorrow's pass today)",
)
def _(c: Ctx) -> Decision:
    import time

    return c.gate().scan(c.ticket(now=int(time.time()) + 86_400).to_qr_text())


@attack(
    "revoked-cert",
    "outsider",
    "Spoofing",
    Reason.CERT_REVOKED,
    "Use a ticket signed after the operator key was reported compromised",
)
def _(c: Ctx) -> Decision:
    qr = c.ticket().to_qr_text()
    gate = c.gate()
    gate.trust = copy.copy(c.net.trust)
    gate.trust.revocations = pki.RevocationList({c.issuer.sig_kid}, set())
    return gate.scan(qr)


@attack(
    "revoked-ticket",
    "outsider",
    "Fare evasion",
    Reason.TICKET_REVOKED,
    "Use a ticket that was refunded or reported stolen",
)
def _(c: Ctx) -> Decision:
    env = c.ticket()
    gate = c.gate()
    gate.trust = copy.copy(c.net.trust)
    gate.trust.revocations = pki.RevocationList(set(), {env.header[1]})
    return gate.scan(env.to_qr_text())


@attack(
    "retired-key-generation",
    "insider",
    "Spoofing",
    Reason.UNKNOWN_KEY,
    "Use a ticket made with a symmetric key generation that has been rotated out",
)
def _(c: Ctx) -> Decision:
    return c.gate(accepted_generations=frozenset({2})).scan(c.ticket().to_qr_text())


# --- protocol abuse --------------------------------------------------------
@attack(
    "downgrade-version",
    "outsider",
    "Tampering",
    Reason.UNSUPPORTED_VERSION,
    "Relabel the ticket as an older, weaker format version",
)
def _(c: Ctx) -> Decision:
    env = c.ticket()
    env.version = 0
    return c.gate().scan(env.to_qr_text())


@attack(
    "alg-confusion",
    "insider",
    "Tampering",
    Reason.BAD_SIGNATURE,
    "Switch the algorithm field so the signature is checked the wrong way",
)
def _(c: Ctx) -> Decision:
    env = c.ticket()
    env.alg = int(SigAlg.ECDSA_P256_SHA256 if c.alg is SigAlg.RSA_PSS_3072_SHA256 else SigAlg.RSA_PSS_3072_SHA256)
    c.remac(env)
    return c.gate().scan(env.to_qr_text())


@attack(
    "alg-policy",
    "outsider",
    "Tampering",
    Reason.UNSUPPORTED_ALG,
    "Present a ticket whose algorithm the gate's policy does not allow",
)
def _(c: Ctx) -> Decision:
    other = SigAlg.ECDSA_P256_SHA256 if c.alg is SigAlg.RSA_PSS_3072_SHA256 else SigAlg.RSA_PSS_3072_SHA256
    return c.gate(allowed_algs=frozenset({other})).scan(c.ticket().to_qr_text())


@attack("truncated", "outsider", "Denial of service", Reason.MALFORMED, "Present a cut-off QR payload")
def _(c: Ctx) -> Decision:
    qr = c.ticket().to_qr_text()
    return c.gate().scan(qr[: len(qr) // 2])


@attack(
    "oversized",
    "outsider",
    "Denial of service",
    Reason.MALFORMED,
    "Present a huge payload to exhaust gate memory or CPU",
)
def _(c: Ctx) -> Decision:
    return c.gate().scan("STX1:" + base45.b45encode(os.urandom(5000)).decode())


@attack(
    "fuzz-500",
    "outsider",
    "Denial of service",
    Reason.MALFORMED,
    "500 randomly corrupted payloads: none may be accepted or crash the gate",
)
def _(c: Ctx) -> Decision:
    raw = c.ticket().to_cbor()
    # Seeded PRNG on purpose: fuzzing must be reproducible. Not used for any cryptography.
    rng = random.Random(1234)  # nosec B311
    gate = c.gate()
    for _ in range(500):
        b = bytearray(raw)
        for _ in range(rng.randint(1, 6)):
            b[rng.randrange(len(b))] ^= rng.randrange(1, 256)  # XOR with non-zero: byte always changes
        d = gate.scan("STX1:" + base45.b45encode(bytes(b)).decode())
        if d.accepted or d.detail.startswith("internal"):
            return d
    return Decision(False, Reason.MALFORMED, detail="all 500 rejected safely")


# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Result:
    attack: Attack
    decision: Decision

    @property
    def passed(self) -> bool:
        return not self.decision.accepted and self.decision.reason is self.attack.expected


def run_all(alg: SigAlg = SigAlg.RSA_PSS_3072_SHA256, only: str | None = None) -> list[Result]:
    ctx = Ctx(new_network(alg), alg)
    chosen = [a for a in ATTACKS if only in (None, a.name)]
    if not chosen:
        raise KeyError(f"no attack named {only!r}")
    return [Result(a, a.run(ctx)) for a in chosen]
