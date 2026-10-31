"""Property-based fuzzing with Hypothesis: the gate must never crash or open on junk."""

import base45
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from sttix.gate import Reason

SETTINGS = settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])


@SETTINGS
@given(st.text(max_size=400))
def test_random_text_never_accepted(make_gate, text: str) -> None:  # type: ignore[no-untyped-def]
    d = make_gate().scan(text)
    assert not d.accepted
    assert not d.detail.startswith("internal")


@SETTINGS
@given(st.binary(max_size=600))
def test_random_cbor_bytes_never_accepted(make_gate, data: bytes) -> None:  # type: ignore[no-untyped-def]
    d = make_gate().scan("STX1:" + base45.b45encode(data).decode())
    assert not d.accepted
    assert d.reason is Reason.MALFORMED or d.reason.value.startswith(("UNSUPPORTED", "UNKNOWN", "BAD"))


@SETTINGS
@given(st.data())
def test_mutated_genuine_ticket_never_accepted(net, make_gate, data) -> None:  # type: ignore[no-untyped-def]
    iss = net.issuers["METRO1"]
    raw = bytearray(iss.seal(iss.new_ticket(1, "Z1", "Z3", 4000)).to_cbor())
    pos = data.draw(st.integers(0, 10_000)) % len(raw)  # ECDSA signature length varies by a byte or two
    raw[pos] ^= data.draw(st.integers(1, 255))
    d = make_gate().scan("STX1:" + base45.b45encode(bytes(raw)).decode())
    assert not d.accepted
