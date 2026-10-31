import pytest

from sttix import attacks
from sttix.ticket import SigAlg

NAMES = [a.name for a in attacks.ATTACKS]


@pytest.mark.parametrize("alg", list(SigAlg), ids=["rsa", "ecdsa"])
@pytest.mark.parametrize("name", NAMES)
def test_attack_blocked_by_expected_control(alg: SigAlg, name: str) -> None:
    (result,) = attacks.run_all(alg, only=name)
    assert not result.decision.accepted, f"{name}: gate opened!"
    assert result.decision.reason is result.attack.expected, (
        f"{name}: blocked by {result.decision.reason}, expected {result.attack.expected}"
    )


def test_suite_has_no_duplicate_names() -> None:
    assert len(NAMES) == len(set(NAMES))
