"""Регрессионные тесты: объекты без CKA_ID не склеиваются в пару.

Историческая ошибка: add_handle/add_object сравнивали entry['key_id'] == key_id,
и для любых двух объектов без CKA_ID (None или b"") условие было истинным —
открытый ключ одного объекта и закрытый ключ другого отображались как одна
пара в --list-keys, а --delete-key N уничтожал оба как «один» ключ.
"""

import ctypes
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import commands
import pkcs11
import pkcs11_structs as structs

CKR_ATTRIBUTE_TYPE_INVALID = 0x00000012
CKK_RSA = structs.CKK_RSA
CKO_PUBLIC_KEY = structs.CKO_PUBLIC_KEY
CKO_PRIVATE_KEY = structs.CKO_PRIVATE_KEY
CKA_ID = structs.CKA_ID
CKA_KEY_TYPE = structs.CKA_KEY_TYPE


class Mock:
    """Мок PKCS#11: объекты задаются как (handle, class, key_id|None, has_id).

    has_id=False — токен отвечает CKR_ATTRIBUTE_TYPE_INVALID на запрос CKA_ID
    (атрибута нет); key_id=b"" — атрибут есть, но пустой.
    """

    def __init__(self, objects):
        self.objects = {obj[0]: obj for obj in objects}
        self.destroyed = []
        self.logout_count = 0
        self.close_session_count = 0
        self.finalize_count = 0
        self.login_count = 0
        self.C_Initialize = lambda _: 0
        self.C_Finalize = self._finalize
        self.C_OpenSession = self._open_session
        self.C_Login = self._login
        self.C_Logout = self._logout
        self.C_CloseSession = self._close_session
        self.C_FindObjectsInit = self._find_objects_init
        self.C_FindObjects = self._find_objects
        self.C_FindObjectsFinal = lambda session: 0
        self.C_GetAttributeValue = self._get_attribute_value
        self.C_DestroyObject = self._destroy_object

    def _open_session(self, slot, flags, app, notify, session_ptr):
        session_ptr._obj.value = 1
        return 0

    def _login(self, session, user, pin_bytes, pin_len):
        self.login_count += 1
        return 0

    def _logout(self, session):
        self.logout_count += 1
        return 0

    def _close_session(self, session):
        self.close_session_count += 1
        return 0

    def _finalize(self, _):
        self.finalize_count += 1
        return 0

    def _find_objects_init(self, session, template_ptr, count):
        if not template_ptr:
            self._search_class = None
            return 0
        arr_type = structs.CK_ATTRIBUTE * count
        arr = ctypes.cast(template_ptr, ctypes.POINTER(arr_type)).contents
        val_ptr = ctypes.cast(arr[0].pValue, ctypes.POINTER(ctypes.c_ulong))
        self._search_class = val_ptr.contents.value
        self._find_cursor = 0
        return 0

    def _find_objects(self, session, obj_ptr, max_obj, count_ptr):
        if self._search_class is None:
            count_ptr._obj.value = 0
            return 0
        handles = [
            handle
            for handle, obj in self.objects.items()
            if obj[1] == self._search_class
        ]
        if self._find_cursor < len(handles):
            obj_ptr._obj.value = handles[self._find_cursor]
            count_ptr._obj.value = 1
            self._find_cursor += 1
        else:
            count_ptr._obj.value = 0
        return 0

    def _get_attribute_value(self, session, obj, attr_ptr, count):
        attr = ctypes.cast(attr_ptr, ctypes.POINTER(structs.CK_ATTRIBUTE)).contents
        _, _, key_id, has_id = self.objects[obj.value]
        if attr.type == CKA_ID and not has_id:
            return CKR_ATTRIBUTE_TYPE_INVALID
        if not attr.pValue:
            if attr.type == CKA_ID:
                attr.ulValueLen = len(key_id)
            elif attr.type == CKA_KEY_TYPE:
                attr.ulValueLen = ctypes.sizeof(ctypes.c_ulong)
            else:
                return CKR_ATTRIBUTE_TYPE_INVALID
            return 0
        if attr.type == CKA_ID:
            ctypes.memmove(attr.pValue, key_id, len(key_id))
        elif attr.type == CKA_KEY_TYPE:
            val = ctypes.c_ulong(CKK_RSA)
            ctypes.memmove(attr.pValue, ctypes.byref(val), ctypes.sizeof(val))
        return 0

    def _destroy_object(self, session, handle):
        self.destroyed.append(handle.value)
        self.objects.pop(handle.value, None)
        return 0


def run_list_keys(monkeypatch, mock, pin=None):
    monkeypatch.setattr(pkcs11, "load_pkcs11_lib", lambda: mock)
    monkeypatch.setattr(commands, "define_pkcs11_functions", lambda x: None)
    return commands.run_command_list_keys(mock, wallet_id=1, pin=pin)

def blocks(out):
    """Разбить вывод --list-keys на блоки записей «Ключ №N»."""
    parts = out.split("Ключ №")
    return ["Ключ №" + p for p in parts[1:]]


def test_list_keys_empty_cka_id_not_paired(monkeypatch, capsys):
    """public и private с пустым CKA_ID — две отдельные записи."""
    mock = Mock([(42, CKO_PUBLIC_KEY, b"", True), (43, CKO_PRIVATE_KEY, b"", True)])
    rc = run_list_keys(monkeypatch, mock, pin="0000")
    out = capsys.readouterr().out
    assert rc == commands.EXIT_OK
    bs = blocks(out)
    assert len(bs) == 2
    assert "Открытый ключ" in bs[0] and "Закрытый ключ" not in bs[0]
    assert "Закрытый ключ" in bs[1] and "Открытый ключ" not in bs[1]
    assert mock.logout_count == 1 and mock.close_session_count == 1
    assert mock.finalize_count == 1


def test_list_keys_missing_cka_id_attr_not_paired(monkeypatch, capsys):
    """CKA_ID отсутствует (токен отвечает ATTRIBUTE_TYPE_INVALID) — не пара."""
    mock = Mock([(42, CKO_PUBLIC_KEY, b"", False), (43, CKO_PRIVATE_KEY, b"", False)])
    rc = run_list_keys(monkeypatch, mock, pin="0000")
    out = capsys.readouterr().out
    assert rc == commands.EXIT_OK
    bs = blocks(out)
    assert len(bs) == 2
    assert "Открытый ключ" in bs[0] and "Закрытый ключ" not in bs[0]
    assert "Закрытый ключ" in bs[1] and "Открытый ключ" not in bs[1]


def test_list_keys_same_nonempty_id_still_paired(monkeypatch, capsys):
    """Совпадающий непустой CKA_ID по-прежнему образует одну пару."""
    mock = Mock([(42, CKO_PUBLIC_KEY, b"k1", True), (43, CKO_PRIVATE_KEY, b"k1", True)])
    rc = run_list_keys(monkeypatch, mock, pin="0000")
    out = capsys.readouterr().out
    assert rc == commands.EXIT_OK
    bs = blocks(out)
    assert len(bs) == 1
    assert "Открытый ключ" in bs[0] and "Закрытый ключ" in bs[0]


def test_delete_key_number_destroys_only_its_own_keyless_object(monkeypatch):
    """--delete-key 2 (безымянный private) не трогает безымянный public."""
    mock = Mock([(42, CKO_PUBLIC_KEY, b"", True), (43, CKO_PRIVATE_KEY, b"", True)])
    monkeypatch.setattr(pkcs11, "load_pkcs11_lib", lambda: mock)
    monkeypatch.setattr(commands, "define_pkcs11_functions", lambda x: None)
    rc = commands.run_command_delete_key_pair(
        mock, wallet_id=1, pin="0000", key_number=2, force=False
    )
    assert rc == commands.EXIT_OK
    assert mock.destroyed == [43]
    assert mock.logout_count == 1 and mock.close_session_count == 1
    assert mock.finalize_count == 1


def test_list_then_delete_numbering_consistent(monkeypatch, capsys):
    """Последовательность: list показывает безымянный private как №2, delete №2
    удаляет ровно тот же хэндл; повторный list показывает одну запись."""
    mock = Mock([(42, CKO_PUBLIC_KEY, b"", True), (43, CKO_PRIVATE_KEY, b"", True)])
    monkeypatch.setattr(pkcs11, "load_pkcs11_lib", lambda: mock)
    monkeypatch.setattr(commands, "define_pkcs11_functions", lambda x: None)
    rc = commands.run_command_list_keys(mock, wallet_id=1, pin="0000")
    out = capsys.readouterr().out
    assert rc == commands.EXIT_OK
    assert "key-number=2" in out
    rc = commands.run_command_delete_key_pair(
        mock, wallet_id=1, pin="0000", key_number=2, force=False
    )
    assert rc == commands.EXIT_OK
    assert mock.destroyed == [43]
    rc = commands.run_command_list_keys(mock, wallet_id=1, pin="0000")
    out = capsys.readouterr().out
    assert rc == commands.EXIT_OK
    bs = blocks(out)
    assert len(bs) == 1 and "Открытый ключ" in bs[0]


def test_delete_keyless_out_of_range_reports_error(monkeypatch, capsys):
    """Негативный кейс: номер вне диапазона — сообщение, ничего не удалено."""
    mock = Mock([(42, CKO_PUBLIC_KEY, b"", True), (43, CKO_PRIVATE_KEY, b"", True)])
    monkeypatch.setattr(pkcs11, "load_pkcs11_lib", lambda: mock)
    monkeypatch.setattr(commands, "define_pkcs11_functions", lambda x: None)
    rc = commands.run_command_delete_key_pair(
        mock, wallet_id=1, pin="0000", key_number=3, force=False
    )
    assert rc == commands.EXIT_OK
    assert "Ключ с таким номером не найден" in capsys.readouterr().out
    assert mock.destroyed == []
