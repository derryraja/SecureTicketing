import os

import pytest

from sttix import crypto
from sttix.ticket import SigAlg


def test_derived_keys_are_independent_and_rotate() -> None:
    master = os.urandom(32)
    aes1, mac1 = crypto.derive_keys(master, "METRO1", 1)
    aes2, mac2 = crypto.derive_keys(master, "METRO1", 2)
    other_op, _ = crypto.derive_keys(master, "METRO2", 1)
    assert len(aes1) == len(mac1) == 32
    assert len({aes1, mac1, aes2, mac2, other_op}) == 5


def test_short_master_secret_rejected() -> None:
    with pytest.raises(ValueError):
        crypto.derive_keys(b"short", "METRO1", 1)


def test_aes_gcm_round_trip_and_aad_binding() -> None:
    key = os.urandom(32)
    nonce, ct = crypto.encrypt(key, b"secret", b"header")
    assert crypto.decrypt(key, nonce, ct, b"header") == b"secret"
    with pytest.raises(ValueError):
        crypto.decrypt(key, nonce, ct, b"tampered header")


def test_nonces_are_unique() -> None:
    key = os.urandom(32)
    assert len({crypto.encrypt(key, b"x", b"")[0] for _ in range(1000)}) == 1000


def test_mac_constant_time_check() -> None:
    key = os.urandom(32)
    tag = crypto.mac(key, b"data")
    assert crypto.mac_ok(key, b"data", tag)
    assert not crypto.mac_ok(key, b"data!", tag)


@pytest.mark.parametrize("alg", list(SigAlg))
def test_sign_verify_and_alg_binding(alg: SigAlg) -> None:
    key = crypto.generate_signing_key(alg)
    sig = crypto.sign(key, b"msg")
    pub = key.public_key()
    assert crypto.verify(pub, alg, b"msg", sig)
    assert not crypto.verify(pub, alg, b"msg2", sig)
    other = next(a for a in SigAlg if a is not alg)
    assert not crypto.verify(pub, other, b"msg", sig)  # algorithm confusion rejected
