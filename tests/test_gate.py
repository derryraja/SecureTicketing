import time

import pytest

from sttix.gate import Direction, Reason
from sttix.keystore import Network
from sttix.ticket import Envelope, Product, Ticket


def issue(net: Network, **kw: object) -> tuple[Ticket, str]:
    args: dict[str, object] = {"product": Product.SINGLE, "origin_zone": "Z1", "dest_zone": "Z3", "fare_minor": 4000}
    args.update(kw)
    return net.issuers["METRO1"].issue(**args)


def test_round_trip_keeps_private_fields(net, make_gate) -> None:  # type: ignore[no-untyped-def]
    ticket, qr = issue(net, payment_ref="UPI-123", concession="student")
    d = make_gate().scan(qr)
    assert d.accepted and d.reason is Reason.OK
    assert d.ticket == ticket


def test_private_fields_not_visible_in_qr(net) -> None:  # type: ignore[no-untyped-def]
    _, qr = issue(net, payment_ref="UPI-SECRET-REF")
    env = Envelope.from_qr_text(qr)
    assert b"UPI-SECRET-REF" not in env.to_cbor()


def test_full_single_journey(net, make_gate) -> None:  # type: ignore[no-untyped-def]
    _, qr = issue(net)
    assert make_gate().scan(qr).accepted
    assert make_gate("Z3", Direction.EXIT).scan(qr).accepted
    assert make_gate().scan(qr).reason is Reason.JOURNEYS_EXHAUSTED


def test_return_ticket_allows_two_journeys(net, make_gate) -> None:  # type: ignore[no-untyped-def]
    _, qr = issue(net, product=Product.RETURN)
    assert make_gate("Z1").scan(qr).accepted
    assert make_gate("Z3", Direction.EXIT).scan(qr).accepted
    assert make_gate("Z3").scan(qr).accepted  # return leg starts at destination
    assert make_gate("Z1", Direction.EXIT).scan(qr).accepted
    assert make_gate("Z1").scan(qr).reason is Reason.JOURNEYS_EXHAUSTED


def test_day_pass_unlimited_any_zone(net, make_gate) -> None:  # type: ignore[no-untyped-def]
    _, qr = issue(net, product=Product.DAY_PASS)
    for zone in ("Z1", "Z5", "Z9"):
        assert make_gate(zone).scan(qr).accepted
        assert make_gate("Z7", Direction.EXIT).scan(qr).accepted


def test_wrong_entry_zone(net, make_gate) -> None:  # type: ignore[no-untyped-def]
    _, qr = issue(net)
    assert make_gate("Z5").scan(qr).reason is Reason.WRONG_ZONE


def test_exit_allowed_after_expiry(net, make_gate) -> None:  # type: ignore[no-untyped-def]
    _, qr = issue(net, valid_seconds=60)
    assert make_gate().scan(qr).accepted
    later = make_gate("Z3", Direction.EXIT, clock=lambda: time.time() + 7200)
    assert later.scan(qr).accepted  # never trap passengers inside


def test_clock_skew_tolerated(net, make_gate) -> None:  # type: ignore[no-untyped-def]
    _, qr = issue(net, now=int(time.time()) + 60)  # issuer clock 60 s ahead
    assert make_gate().scan(qr).accepted


def test_audit_log_has_no_private_data(net, make_gate, tmp_path) -> None:  # type: ignore[no-untyped-def]
    _, qr = issue(net, payment_ref="UPI-SECRET-REF")
    gate = make_gate(audit_path=tmp_path / "audit.log")
    gate.scan(qr)
    gate.scan("garbage")
    log = (tmp_path / "audit.log").read_text()
    assert "UPI-SECRET-REF" not in log
    assert log.count("\n") == 2


@pytest.mark.parametrize("payload", ["", "STX1:", "STX1:!!!!", "hello", "STX2:ABC", "STX1:" + "A" * 3000])
def test_garbage_rejected(make_gate, payload: str) -> None:  # type: ignore[no-untyped-def]
    d = make_gate().scan(payload)
    assert not d.accepted and d.reason is Reason.MALFORMED
