from pathlib import Path

import pytest

from sttix.cli import main


def test_cli_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["init", "--alg", "ecdsa"]) == 0
    assert (tmp_path / ".sttix" / "root_cert.pem").exists()
    assert (tmp_path / ".sttix" / "operators" / "METRO1" / "signing_key.pem").stat().st_mode & 0o077 == 0
    assert main(["issue", "--payment-ref", "X1"]) == 0
    assert (tmp_path / "tickets" / "ticket.png").exists()
    assert main(["scan", "--file", "tickets/ticket.txt"]) == 0
    assert main(["scan", "--file", "tickets/ticket.txt", "--gate", "G2"]) == 3  # passback
    assert main(["scan", "--file", "tickets/ticket.txt", "--zone", "Z3", "--direction", "exit"]) == 0
    assert main(["revoke", "--operator", "METRO1"]) == 0
    assert main(["issue", "--out", "tickets/t2"]) == 0
    assert main(["scan", "--file", "tickets/t2.txt"]) == 3  # revoked cert


def test_init_refuses_to_overwrite(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["init", "--alg", "ecdsa"]) == 0
    assert main(["init", "--alg", "ecdsa"]) == 1


def test_scan_without_keystore(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["scan", "STX1:AAA"]) == 2


def test_attack_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["attack", "--alg", "ecdsa", "--only", "tamper-fare"]) == 0
