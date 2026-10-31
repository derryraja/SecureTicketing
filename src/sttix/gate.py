"""Offline gate validator.

Checks run cheapest-first and stop at the first failure, so junk is rejected
before any expensive public-key operation (a basic denial-of-service defence):

    1. parse          QR prefix, Base45, CBOR structure, size limit
    2. version        only supported formats (blocks downgrade to older formats)
    3. algorithm      only allowed signature algorithms
    4. key lookup     symmetric key generation and operator certificate known
    5. HMAC           constant-time check with the operator-shared key
    6. certificate    chains to the root, in date, not revoked, operator matches
    7. signature      RSA-PSS / ECDSA with the certificate's public key
    8. decrypt        AES-256-GCM (also authenticates the header via AAD)
    9. fields         strict type checks on every decoded field
   10. business rules validity window, revoked ticket, zone, entry/exit state

Every decision is written to an audit log without any private ticket data.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import enum
import json
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import cbor2

from . import crypto
from .pki import TrustStore, operator_of
from .ticket import SUPPORTED_VERSIONS, Envelope, Product, SigAlg, Ticket


class Reason(str, enum.Enum):
    OK = "OK"
    MALFORMED = "MALFORMED"
    UNSUPPORTED_VERSION = "UNSUPPORTED_VERSION"
    UNSUPPORTED_ALG = "UNSUPPORTED_ALG"
    UNKNOWN_KEY = "UNKNOWN_KEY"
    BAD_MAC = "BAD_MAC"
    CERT_INVALID = "CERT_INVALID"
    CERT_EXPIRED = "CERT_EXPIRED"
    CERT_REVOKED = "CERT_REVOKED"
    OPERATOR_MISMATCH = "OPERATOR_MISMATCH"
    BAD_SIGNATURE = "BAD_SIGNATURE"
    DECRYPT_FAILED = "DECRYPT_FAILED"
    NOT_YET_VALID = "NOT_YET_VALID"
    EXPIRED = "EXPIRED"
    TICKET_REVOKED = "TICKET_REVOKED"
    WRONG_ZONE = "WRONG_ZONE"
    PASSBACK = "PASSBACK"
    JOURNEYS_EXHAUSTED = "JOURNEYS_EXHAUSTED"
    NOT_ENTERED = "NOT_ENTERED"
    EXCESS_FARE = "EXCESS_FARE"


class Direction(str, enum.Enum):
    ENTRY = "entry"
    EXIT = "exit"


@dataclass(frozen=True)
class Decision:
    accepted: bool
    reason: Reason
    ticket: Ticket | None = None
    detail: str = ""

    @property
    def action(self) -> str:
        if self.accepted:
            return "OPEN"
        if self.reason is Reason.EXCESS_FARE:
            return "REJECT – go to Excess Fare Office"
        return "REJECT"


class JourneyStore:
    """Tracks where each ticket is (inside or outside the paid area).

    Shared by every gate in a station, so a screenshot of one ticket cannot be
    used at two gates. Backed by SQLite: ``:memory:`` for tests, or a file path
    so separate command-line runs see the same state.
    """

    def __init__(self, path: str | Path = ":memory:") -> None:
        self._db = sqlite3.connect(str(path))
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS journeys ("
            " ticket_id BLOB PRIMARY KEY, inside INTEGER NOT NULL,"
            " entries INTEGER NOT NULL, last_gate TEXT, updated_at INTEGER)"
        )
        self._db.commit()

    def close(self) -> None:
        self._db.close()

    def __del__(self) -> None:
        with contextlib.suppress(Exception):  # best-effort cleanup at interpreter shutdown
            self._db.close()

    def get(self, ticket_id: bytes) -> tuple[bool, int]:
        row = self._db.execute("SELECT inside, entries FROM journeys WHERE ticket_id = ?", (ticket_id,)).fetchone()
        return (bool(row[0]), int(row[1])) if row else (False, 0)

    def record(self, ticket_id: bytes, inside: bool, entries: int, gate: str) -> None:
        self._db.execute(
            "INSERT INTO journeys VALUES (?, ?, ?, ?, ?) ON CONFLICT(ticket_id) DO UPDATE SET"
            " inside = excluded.inside, entries = excluded.entries,"
            " last_gate = excluded.last_gate, updated_at = excluded.updated_at",
            (ticket_id, int(inside), entries, gate, int(time.time())),
        )
        self._db.commit()


@dataclass
class Gate:
    gate_id: str
    zone: str
    direction: Direction
    trust: TrustStore
    master_secrets: dict[str, bytes]  # operator_id -> master secret
    journeys: JourneyStore = field(default_factory=JourneyStore)
    allowed_algs: frozenset[SigAlg] = frozenset(SigAlg)
    accepted_generations: frozenset[int] = frozenset({1})
    clock_skew: int = 120  # seconds of tolerance for gate/issuer clock drift
    clock: Callable[[], float] = time.time
    audit_path: Path | None = None
    audit: list[dict[str, object]] = field(default_factory=list)

    # ------------------------------------------------------------------
    def scan(self, qr_text: str) -> Decision:
        try:
            decision = self._validate(qr_text)
        except Exception as exc:  # fail closed: any unexpected error rejects
            decision = Decision(False, Reason.MALFORMED, detail=f"internal: {type(exc).__name__}")
        self._log(decision)
        return decision

    def _reject(self, reason: Reason, detail: str = "", ticket: Ticket | None = None) -> Decision:
        return Decision(False, reason, ticket, detail)

    def _validate(self, qr_text: str) -> Decision:
        now = int(self.clock())
        now_dt = dt.datetime.fromtimestamp(now, dt.timezone.utc)

        # 1 parse
        try:
            env = Envelope.from_qr_text(qr_text)
        except ValueError as exc:
            return self._reject(Reason.MALFORMED, str(exc))

        # 2 version
        if env.version not in SUPPORTED_VERSIONS:
            return self._reject(Reason.UNSUPPORTED_VERSION, f"version {env.version}")

        # 3 algorithm
        try:
            alg = SigAlg(env.alg)
        except ValueError:
            return self._reject(Reason.UNSUPPORTED_ALG, f"alg {env.alg}")
        if alg not in self.allowed_algs:
            return self._reject(Reason.UNSUPPORTED_ALG, f"{alg.name} not allowed by policy")

        # 4 key lookup
        operator = env.operator_hint
        if operator is None or operator not in self.master_secrets:
            return self._reject(Reason.UNKNOWN_KEY, "unknown operator")
        if env.sym_kid not in self.accepted_generations:
            return self._reject(Reason.UNKNOWN_KEY, f"key generation {env.sym_kid} not accepted")
        aes_key, hmac_key = crypto.derive_keys(self.master_secrets[operator], operator, env.sym_kid)

        # 5 HMAC (cheap, constant time)
        if len(env.mac) != crypto.MAC_BYTES or not crypto.mac_ok(hmac_key, env.mac_input(), env.mac):
            return self._reject(Reason.BAD_MAC)

        # 6 certificate
        cert, why = self.trust.check_cert(env.sig_kid, now_dt)
        if cert is None:
            return self._reject(Reason(why))
        if operator_of(cert) != operator:
            return self._reject(Reason.OPERATOR_MISMATCH)

        # 7 signature (also rejects an alg that does not match the cert's key type)
        if not crypto.verify(cert.public_key(), alg, env.sig_input(), env.signature):  # type: ignore[arg-type]
            return self._reject(Reason.BAD_SIGNATURE)

        # 8 decrypt
        try:
            private = cbor2.loads(crypto.decrypt(aes_key, env.nonce, env.ciphertext, env.aad()))
        except Exception:
            return self._reject(Reason.DECRYPT_FAILED)

        # 9 strict field validation
        try:
            if not isinstance(private, dict):
                raise ValueError("private part is not a map")
            ticket = Ticket.from_parts(env.header, private)
        except ValueError as exc:
            return self._reject(Reason.MALFORMED, str(exc))

        # 10 business rules
        return self._apply_rules(ticket, now)

    def _apply_rules(self, t: Ticket, now: int) -> Decision:
        if t.ticket_id in self.trust.revocations.ticket_ids:
            return self._reject(Reason.TICKET_REVOKED, ticket=t)

        inside, entries = self.journeys.get(t.ticket_id)
        day_pass = t.product is Product.DAY_PASS

        if self.direction is Direction.ENTRY:
            if now < t.valid_from - self.clock_skew:
                return self._reject(Reason.NOT_YET_VALID, ticket=t)
            if now > t.valid_to + self.clock_skew:
                return self._reject(Reason.EXPIRED, ticket=t)
            if inside:
                return self._reject(Reason.PASSBACK, "ticket already inside the paid area", t)
            allowed = t.product.journeys_allowed
            if allowed and entries >= allowed:
                return self._reject(Reason.JOURNEYS_EXHAUSTED, ticket=t)
            valid_zones = {t.origin_zone} if t.product is Product.SINGLE else {t.origin_zone, t.dest_zone}
            if not day_pass and self.zone not in valid_zones:
                return self._reject(Reason.WRONG_ZONE, f"ticket not valid from {self.zone}", t)
            self.journeys.record(t.ticket_id, True, entries + 1, self.gate_id)
            return Decision(True, Reason.OK, t)

        # EXIT: expiry is deliberately not enforced on exit, so passengers
        # are never trapped inside if their ticket lapses mid-journey.
        if not inside:
            return self._reject(Reason.NOT_ENTERED, ticket=t)
        if not day_pass:
            valid_exits = {t.dest_zone} if t.product is Product.SINGLE else {t.origin_zone, t.dest_zone}
            if self.zone not in valid_exits:
                return self._reject(Reason.EXCESS_FARE, f"paid to {t.dest_zone}, exiting at {self.zone}", t)
        self.journeys.record(t.ticket_id, False, entries, self.gate_id)
        return Decision(True, Reason.OK, t)

    # ------------------------------------------------------------------
    def _log(self, d: Decision) -> None:
        entry: dict[str, object] = {
            "ts": int(self.clock()),
            "gate": self.gate_id,
            "direction": self.direction.value,
            "accepted": d.accepted,
            "reason": d.reason.value,
            "ticket_id": d.ticket.ticket_id_hex if d.ticket else None,
            "detail": d.detail,
        }
        self.audit.append(entry)
        if self.audit_path:
            with self.audit_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
