from __future__ import annotations

import pytest

from sttix.gate import Direction, Gate, JourneyStore
from sttix.keystore import Network, new_network
from sttix.ticket import SigAlg


@pytest.fixture(scope="session", params=list(SigAlg), ids=["rsa", "ecdsa"])
def net(request: pytest.FixtureRequest) -> Network:
    return new_network(request.param, ("METRO1", "METRO2"))


@pytest.fixture
def store() -> JourneyStore:
    return JourneyStore()


@pytest.fixture
def make_gate(net: Network, store: JourneyStore):  # type: ignore[no-untyped-def]
    def _make(zone: str = "Z1", direction: Direction = Direction.ENTRY, **kw: object) -> Gate:
        return Gate(f"G-{zone}-{direction.value}", zone, direction, net.trust, net.master_secrets, store, **kw)  # type: ignore[arg-type]

    return _make
