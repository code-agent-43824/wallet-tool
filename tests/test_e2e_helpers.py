"""Проверки защиты стенда и преобразования открытого ключа без SSH и токена."""

import shutil

import pytest

from e2e import conftest as stand
from e2e.verify_signature import verify


@pytest.fixture
def ssh_calls(monkeypatch):
    calls = []

    def fake_ssh(script):
        calls.append(script)
        if "--list-wallets" in script:
            return 0, (
                "  Кошелёк в слоте 1:\n    Серийный номер: other\n"
                "  Кошелёк в слоте 2:\n    Серийный номер: test\n"
            ), ""
        return 0, "Список ключей в кошельке:\n", ""

    monkeypatch.setattr(stand, "ssh_run", fake_ssh)
    monkeypatch.setattr(stand, "WT_SSH", "fake")
    monkeypatch.setattr(stand, "WT_SERIAL", "test")
    monkeypatch.setattr(stand, "WT_ALLOW_WIPE", "1")
    monkeypatch.setattr(stand, "WT_SLOT", "")
    monkeypatch.setattr(stand, "WT_PIN", "dummy")
    return calls


@pytest.mark.parametrize("serial,permission", [
    ("", "1"), ("auto", "1"), ("AUTO", "1"), ("test", ""), ("test", "0"),
])
def test_wipe_requires_explicit_consent(monkeypatch, ssh_calls, serial, permission):
    monkeypatch.setattr(stand, "WT_SERIAL", serial)
    monkeypatch.setattr(stand, "WT_ALLOW_WIPE", permission)
    monkeypatch.setattr(stand, "WT_SLOT", "2")
    with pytest.raises(pytest.fail.Exception, match="WT_ALLOW_WIPE"):
        stand.force_delete_all({"slot": 2})
    assert not ssh_calls


@pytest.mark.parametrize("serial,slot", [("missing", ""), ("test", "1")])
def test_wipe_checks_serial_even_with_manual_slot(monkeypatch, ssh_calls, serial, slot):
    monkeypatch.setattr(stand, "WT_SERIAL", serial)
    monkeypatch.setattr(stand, "WT_SLOT", slot)
    with pytest.raises(pytest.fail.Exception, match="серийный номер"):
        stand.force_delete_all({"slot": 1})
    assert all("--list-wallets" in cmd for cmd in ssh_calls)


def test_wipe_rechecks_slot_during_teardown(monkeypatch, ssh_calls):
    target = stand.resolve_wallet()
    assert target == {"slot": 2, "serial": "test"}
    stand.force_delete_all(target)
    assert sum("--delete-key --force --wallet-id 2" in cmd for cmd in ssh_calls) == 1
    ssh_calls.clear()

    def moved_token(cmd):
        ssh_calls.append(cmd)
        return 0, "Кошелёк в слоте 1:\nСерийный номер: test\n", ""

    monkeypatch.setattr(stand, "ssh_run", moved_token)
    with pytest.raises(pytest.fail.Exception, match="изменился"):
        stand.force_delete_all(target)
    assert len(ssh_calls) == 1 and "--list-wallets" in ssh_calls[0]


@pytest.mark.skipif(not shutil.which("openssl"), reason="Для проверки нужен OpenSSL")
@pytest.mark.parametrize("compressed", [True, False])
@pytest.mark.parametrize("wrapped", [True, False])
def test_secp256k1_verification(compressed, wrapped):
    # Тестовая подпись OpenSSL для b"wallet-tool e2e test" и её открытый ключ.
    x = "ecfea3b778769641d2f0f931cc5c58436b0425137f7e72f222062c752155af0b"
    y = "75bb7a132ff345c8ab7e67210183a59ead59577e6f8e71764362b3e6c58215d0"
    point = bytes.fromhex("02" + x if compressed else "04" + x + y)
    if wrapped:
        point = bytes([4, len(point)]) + point
    signature = bytes.fromhex(
        "06d7fd0b49ccbd76f4e750669043ff353ba1ac61ad250679d2329a752f82776c"
        "45c689f5afd4be25f2b9bd59008fe173964308595edc37de6c44eeddc70ea422"
    )
    assert verify(point, signature, b"wallet-tool e2e test")
    assert not verify(point, signature, b"changed")
