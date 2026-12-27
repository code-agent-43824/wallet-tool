"""Значение закрытого ключа (CKA_VALUE) никогда не печатается командой list-keys.

Регрессия: для типов ключей, отсутствующих в списке известных (включая
CKK_VENDOR_BIP32, которым занимается --import-keys, и случай, когда
CKA_KEY_TYPE прочитать не удалось), ветка вывода печатала CKA_VALUE закрытого
ключа в консоль в hex. Мастер-приватный ключ BIP32, импортированный без
CKA_SENSITIVE, читается через C_GetAttributeValue — секрет попадал на терминал.
"""

import ctypes
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import commands
import pkcs11
import pkcs11_structs as structs

BIP32_PRIV_VALUE = bytes(range(32))
UNKNOWN_KEY_TYPE = 0x1234ABCD  # нет ни в key_type_description, ни в списке вывода


def _make_pkcs11_mock(attr_map, calls):
    """Мок PKCS#11: пары ключей из attr_map {handle: {тип_атрибута: значение}}."""
    pkcs11_mock = SimpleNamespace()

    pkcs11_mock.C_Initialize = lambda _: calls.append("C_Initialize") or 0
    pkcs11_mock.C_Finalize = lambda _: calls.append("C_Finalize") or 0

    def open_session(slot, flags, app, notify, session_ptr):
        session_ptr._obj.value = 1
        calls.append("C_OpenSession")
        return 0

    pkcs11_mock.C_OpenSession = open_session

    def login(session, user, pin, pin_len):
        calls.append("C_Login")
        return 0

    pkcs11_mock.C_Login = login
    pkcs11_mock.C_Logout = lambda session: calls.append("C_Logout") or 0
    pkcs11_mock.C_CloseSession = (
        lambda session: calls.append("C_CloseSession") or 0
    )

    current_class = None

    def find_objects_init(session, template_ptr, count):
        nonlocal current_class
        find_objects.returned.clear()  # новый поиск — состояние поиска сбрасывается
        arr_type = structs.CK_ATTRIBUTE * count
        arr = ctypes.cast(template_ptr, ctypes.POINTER(arr_type)).contents
        val_ptr = ctypes.cast(
            arr[0].pValue, ctypes.POINTER(ctypes.c_ulong)
        )
        current_class = val_ptr.contents.value
        return 0

    pkcs11_mock.C_FindObjectsInit = find_objects_init

    def find_objects(session, obj_ptr, max_obj, count_ptr):
        cls = (
            structs.CKO_PUBLIC_KEY
            if current_class == structs.CKO_PUBLIC_KEY
            else structs.CKO_PRIVATE_KEY
        )
        pending = [h for h in attr_map if attr_map[h]["_class"] == cls]
        pending = [h for h in pending if h not in find_objects.returned]
        if pending:
            handle = pending[0]
            find_objects.returned.add(handle)
            obj_ptr._obj.value = handle
            count_ptr._obj.value = 1
        else:
            count_ptr._obj.value = 0
        return 0

    find_objects.returned = set()
    pkcs11_mock.C_FindObjects = find_objects
    pkcs11_mock.C_FindObjectsFinal = lambda session: 0

    def get_attribute_value(session, obj, attr_ptr, count):
        attr = ctypes.cast(
            attr_ptr, ctypes.POINTER(structs.CK_ATTRIBUTE)
        ).contents
        handle = obj if isinstance(obj, int) else obj.value
        data = attr_map.get(handle, {})

        if not attr.pValue:
            if attr.type == structs.CKA_KEY_TYPE:
                attr.ulValueLen = ctypes.sizeof(ctypes.c_ulong)
            elif attr.type in data:
                attr.ulValueLen = len(data[attr.type])
            else:
                attr.ulValueLen = 0
            return 0

        if attr.type == structs.CKA_KEY_TYPE:
            val = ctypes.c_ulong(data.get(attr.type, 0))
            ctypes.memmove(attr.pValue, ctypes.byref(val), ctypes.sizeof(val))
        elif attr.type in data:
            ctypes.memmove(attr.pValue, data[attr.type], len(data[attr.type]))
        return 0

    pkcs11_mock.C_GetAttributeValue = get_attribute_value
    return pkcs11_mock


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


def _install(monkeypatch, pkcs11_mock):
    monkeypatch.setattr(pkcs11, "load_pkcs11_lib", lambda: pkcs11_mock)
    monkeypatch.setattr(commands, "define_pkcs11_functions", lambda x: None)


def test_bip32_private_value_not_printed(monkeypatch, capsys):
    """CKK_VENDOR_BIP32: секрет не печатается, открытый ключ печатается."""
    pub, priv = _key_pair(700, 701, structs.CKK_VENDOR_BIP32)
    attr_map = {700: pub, 701: priv}
    pkcs11_mock = _make_pkcs11_mock(attr_map, [])
    _install(monkeypatch, pkcs11_mock)

    assert commands.list_keys(wallet_id=1, pin="0000") == commands.EXIT_OK

    out = capsys.readouterr().out
    assert "      CKA_VALUE (HEX):" in out  # открытый ключ печатается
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
    pkcs11_mock = _make_pkcs11_mock(attr_map, [])
    _install(monkeypatch, pkcs11_mock)

    assert commands.list_keys(wallet_id=1, pin="0000") == commands.EXIT_OK

    out = capsys.readouterr().out
    assert "      CKA_VALUE (HEX):" in out  # открытый ключ печатается
    for block in _collect_private_blocks(out):
        assert all("CKA_VALUE" not in line for line in block)
    assert BIP32_PRIV_VALUE.hex().upper() not in out.replace(" ", "")


def test_two_commands_sequence_and_session_cleanup(monkeypatch, capsys):
    """Два запуска подряд: секрет не течёт, сессия каждый раз закрывается."""
    pub1, priv1 = _key_pair(700, 701, structs.CKK_VENDOR_BIP32)
    pub2, priv2 = _key_pair(702, 703, UNKNOWN_KEY_TYPE)
    attr_map = {700: pub1, 701: priv1, 702: pub2, 703: priv2}
    calls = []
    pkcs11_mock = _make_pkcs11_mock(attr_map, calls)
    _install(monkeypatch, pkcs11_mock)

    for _ in range(2):
        assert commands.list_keys(wallet_id=1, pin="0000") == commands.EXIT_OK

    out = capsys.readouterr().out
    # обе пары показаны дважды
    assert out.count("    Закрытый ключ") == 4
    for block in _collect_private_blocks(out):
        assert all("CKA_VALUE" not in line for line in block)

    # полный цикл на каждый запуск, ничего не осталось открытым/залогиненным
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
