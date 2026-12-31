"""Значение закрытого ключа (CKA_VALUE) никогда не печатается командой list-keys.

Регрессия: для типов ключей, отсутствующих в списке известных (включая
CKK_VENDOR_BIP32, которым занимается --import-keys, и случай, когда
CKA_KEY_TYPE прочитать не удалось), ветка вывода печатала CKA_VALUE закрытого
ключа в консоль в hex. Мастер-приватный ключ BIP32, импортированный без
CKA_SENSITIVE, читается через C_GetAttributeValue — секрет попадал на терминал.
"""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import commands
import pkcs11_structs as structs
from key_objects import KeyObjects

BIP32_PRIV_VALUE = bytes(range(32))
UNKNOWN_KEY_TYPE = 0x1234ABCD  # нет ни в key_type_description, ни в списке вывода


def _key_pair(pub_handle, priv_handle, key_type, private_value=None):
    """Строит записи attr_map для одной пары ключей с читаемым CKA_VALUE."""
    pub = {
        "_class": structs.CKO_PUBLIC_KEY,
        structs.CKA_LABEL: b"pub",
        structs.CKA_ID: f"id-{pub_handle}".encode(),
        structs.CKA_KEY_TYPE: key_type,
    }
    priv = {
        "_class": structs.CKO_PRIVATE_KEY,
        structs.CKA_LABEL: b"priv",
        structs.CKA_ID: f"id-{pub_handle}".encode(),
        structs.CKA_KEY_TYPE: key_type,
    }
    pub[structs.CKA_VALUE] = bytes(range(16))
    priv[structs.CKA_VALUE] = (
        private_value if private_value is not None else bytes(range(32))
    )
    return pub, priv


def _collect_private_blocks(out):
    """Блоки строк после каждого 'Закрытый ключ' (строки с отступом)."""
    blocks = []
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if line == "    Закрытый ключ":
            block = []
            for follow in lines[i + 1 :]:
                if not follow.startswith("      "):
                    break
                block.append(follow)
            blocks.append(block)
    return blocks


def test_bip32_private_value_not_printed(monkeypatch, capsys):
    """CKK_VENDOR_BIP32: секрет не печатается, открытый ключ печатается."""
    pub, priv = _key_pair(700, 701, structs.CKK_VENDOR_BIP32)
    attr_map = {700: pub, 701: priv}
    mock = KeyObjects(attr_map)
    mock.install(monkeypatch)

    assert commands.list_keys(wallet_id=1, pin="0000") == commands.EXIT_OK

    out = capsys.readouterr().out
    assert "      CKA_VALUE (HEX):" in out  # открытый ключ печатается
    assert (701, structs.CKA_VALUE) not in mock.reads
    for block in _collect_private_blocks(out):
        assert all("CKA_VALUE" not in line for line in block)
        assert "      CKA_LABEL: priv" in block
        assert "      CKA_ID: id-700" in block
    assert BIP32_PRIV_VALUE.hex() not in out.replace(" ", "")
    assert BIP32_PRIV_VALUE.hex().upper() not in out.replace(" ", "")


def test_unknown_key_type_private_value_not_printed(monkeypatch, capsys):
    """Неизвестный CKA_KEY_TYPE: секрет закрытого ключа не печатается."""
    pub, priv = _key_pair(700, 701, UNKNOWN_KEY_TYPE)
    attr_map = {700: pub, 701: priv}
    mock = KeyObjects(attr_map)
    mock.install(monkeypatch)

    assert commands.list_keys(wallet_id=1, pin="0000") == commands.EXIT_OK

    out = capsys.readouterr().out
    assert "      CKA_VALUE (HEX):" in out  # открытый ключ печатается
    assert (701, structs.CKA_VALUE) not in mock.reads
    for block in _collect_private_blocks(out):
        assert all("CKA_VALUE" not in line for line in block)
    assert BIP32_PRIV_VALUE.hex().upper() not in out.replace(" ", "")


def test_two_commands_sequence_and_session_cleanup(monkeypatch, capsys):
    """Два запуска подряд: секрет не течёт, сессия каждый раз закрывается."""
    pub1, priv1 = _key_pair(700, 701, structs.CKK_VENDOR_BIP32)
    pub2, priv2 = _key_pair(702, 703, UNKNOWN_KEY_TYPE)
    attr_map = {700: pub1, 701: priv1, 702: pub2, 703: priv2}
    mock = KeyObjects(attr_map)
    mock.install(monkeypatch)

    for _ in range(2):
        assert commands.list_keys(wallet_id=1, pin="0000") == commands.EXIT_OK

    out = capsys.readouterr().out
    # обе пары показаны дважды
    assert out.count("    Закрытый ключ") == 4
    assert (701, structs.CKA_VALUE) not in mock.reads
    for block in _collect_private_blocks(out):
        assert all("CKA_VALUE" not in line for line in block)

    # полный цикл на каждый запуск, ничего не осталось открытым/залогиненным
    calls = mock.calls
    assert calls.count("C_Initialize") == 2
    assert calls.count("C_OpenSession") == 2
    assert calls.count("C_Login") == 2
    assert calls.count("C_Logout") == 2
    assert calls.count("C_CloseSession") == 2
    assert calls.count("C_Finalize") == 2
    # каждая сессия закрыта до открытия следующей (нет пересечений)
    logins = [i for i, c in enumerate(calls) if c == "C_Login"]
    logouts = [i for i, c in enumerate(calls) if c == "C_Logout"]
    for i, login_idx in enumerate(logins):
        assert logouts[i] > login_idx
        if i + 1 < len(logins):
            assert logouts[i] < logins[i + 1]
