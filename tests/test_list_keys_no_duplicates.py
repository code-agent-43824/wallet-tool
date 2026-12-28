"""Регрессионные тесты на дублирование записей в --list-keys.

Историческая ошибка: второй проход по открытым ключам повторно вызывал
add_object для хэндлов, уже добавленных первым проходом, из-за чего каждый
несматчеванный открытый ключ выводился дважды под разными key-number.
Это рассинхронизировало нумерацию --list-keys с --sign/--delete-key.
"""

import ctypes
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import commands
import pkcs11
import pkcs11_structs as structs


class ListKeysMock:
    """Мок PKCS#11: объекты задаются списком (handle, class, key_id, key_type)."""

    def __init__(self, objects, get_attribute_value=None, find_objects_init_rv=0):
        self.objects = {obj[0]: obj for obj in objects}
        self._get_attribute_value = get_attribute_value
        self._find_objects_init_rv = find_objects_init_rv
        self.logout_count = 0
        self.close_session_count = 0
        self.finalize_count = 0
        self.C_Initialize = lambda _: 0
        self.C_OpenSession = self._open_session
        self.C_Login = lambda session, user, pin_bytes, pin_len: 0
        self.C_FindObjectsInit = self._find_objects_init
        self.C_FindObjects = self._find_objects
        self.C_FindObjectsFinal = lambda session: 0
        self.C_CloseSession = self._close_session
        self.C_Logout = self._logout
        self.C_Finalize = self._finalize
        if get_attribute_value is None:
            self.C_GetAttributeValue = lambda *args: 0
        else:
            self.C_GetAttributeValue = get_attribute_value

    def _open_session(self, slot, flags, app, notify, session_ptr):
        session_ptr._obj.value = 1
        return 0

    def _find_objects_init(self, session, template_ptr, count):
        arr_type = structs.CK_ATTRIBUTE * count
        arr = ctypes.cast(template_ptr, ctypes.POINTER(arr_type)).contents
        attr = arr[0]
        val = ctypes.cast(attr.pValue, ctypes.POINTER(ctypes.c_ulong)).contents
        self._search_class = val.value
        self._find_cursor = 0
        return self._find_objects_init_rv

    def _find_objects(self, session, obj_ptr, max_obj, count_ptr):
        handles = [
            handle
            for handle, obj_class, _, _ in self.objects.values()
            if obj_class == self._search_class
        ]
        if self._find_cursor < len(handles):
            obj_ptr._obj.value = handles[self._find_cursor]
            count_ptr._obj.value = 1
            self._find_cursor += 1
        else:
            count_ptr._obj.value = 0
        return 0

    def _close_session(self, session):
        self.close_session_count += 1
        return 0

    def _logout(self, session):
        self.logout_count += 1
        return 0

    def _finalize(self, _):
        self.finalize_count += 1
        return 0


def attribute_reader(objects):
    """Считыватель атрибутов: id/type по handle, остальные атрибуты пустые."""

    by_handle = {obj[0]: obj for obj in objects}

    def get_attribute_value(session, obj, attr_ptr, count):
        attr = ctypes.cast(
            attr_ptr, ctypes.POINTER(structs.CK_ATTRIBUTE)
        ).contents
        handle, _, key_id, key_type = by_handle[obj.value]
        if not attr.pValue:
            if attr.type == structs.CKA_ID:
                attr.ulValueLen = len(key_id)
            elif attr.type == structs.CKA_KEY_TYPE:
                attr.ulValueLen = ctypes.sizeof(ctypes.c_ulong)
            else:
                attr.ulValueLen = 0
            return 0
        if attr.type == structs.CKA_ID:
            ctypes.memmove(attr.pValue, key_id, len(key_id))
        elif attr.type == structs.CKA_KEY_TYPE:
            val = ctypes.c_ulong(key_type)
            ctypes.memmove(attr.pValue, ctypes.byref(val), ctypes.sizeof(val))
        return 0

    return get_attribute_value


def run_list_keys(monkeypatch, mock, pin=None):
    monkeypatch.setattr(pkcs11, "load_pkcs11_lib", lambda: mock)
    monkeypatch.setattr(commands, "define_pkcs11_functions", lambda x: None)
    return commands.run_command_list_keys(mock, wallet_id=1, pin=pin)


def test_list_keys_public_only_no_pin_lists_each_key_once(monkeypatch, capsys):
    """Открытый ключ без парного закрытого выводится один раз, даже без PIN."""
    objects = [
        (42, structs.CKO_PUBLIC_KEY, b"aaa1", structs.CKK_RSA),
    ]
    mock = ListKeysMock(objects, attribute_reader(objects))

    rc = run_list_keys(monkeypatch, mock, pin=None)

    out = capsys.readouterr().out
    assert rc == commands.EXIT_OK
    assert out.count("Ключ №1") == 1
    assert "Ключ №2" not in out
    assert out.count("Открытый ключ") == 1


def test_list_keys_with_pin_orphan_public_listed_once(monkeypatch, capsys):
    """С PIN: пара public+private объединена, сирота-открытый ключ выведен раз."""
    objects = [
        (42, structs.CKO_PUBLIC_KEY, b"aaa1", structs.CKK_RSA),
        (43, structs.CKO_PUBLIC_KEY, b"bbb2", structs.CKK_RSA),
        (44, structs.CKO_PRIVATE_KEY, b"aaa1", structs.CKK_RSA),
    ]
    mock = ListKeysMock(objects, attribute_reader(objects))

    rc = run_list_keys(monkeypatch, mock, pin="0000")

    out = capsys.readouterr().out
    assert rc == commands.EXIT_OK
    # Ровно две записи: №1 — пара aaa1, №2 — сирота bbb2.
    assert out.count("Ключ №1") == 1
    assert out.count("Ключ №2") == 1
    assert "Ключ №3" not in out
    # Пара содержит и открытый, и закрытый ключ; сирота — только открытый.
    assert out.count("Открытый ключ") == 2
    assert out.count("Закрытый ключ") == 1


def test_list_keys_two_public_same_id_no_pin_no_duplicates(monkeypatch, capsys):
    """Два открытых ключа с одним CKA_ID без закрытых: каждая запись одна."""
    objects = [
        (42, structs.CKO_PUBLIC_KEY, b"aaa1", structs.CKK_RSA),
        (43, structs.CKO_PUBLIC_KEY, b"aaa1", structs.CKK_RSA),
    ]
    mock = ListKeysMock(objects, attribute_reader(objects))

    rc = run_list_keys(monkeypatch, mock, pin=None)

    out = capsys.readouterr().out
    assert rc == commands.EXIT_OK
    assert out.count("Ключ №1") == 1
    assert out.count("Ключ №2") == 1
    assert "Ключ №3" not in out


def test_list_keys_resources_released_after_run(monkeypatch, capsys):
    """После команды Logout/CloseSession/Finalize вызваны ровно по одному разу."""
    objects = [
        (42, structs.CKO_PUBLIC_KEY, b"aaa1", structs.CKK_RSA),
        (43, structs.CKO_PRIVATE_KEY, b"aaa1", structs.CKK_RSA),
    ]
    mock = ListKeysMock(objects, attribute_reader(objects))

    rc = run_list_keys(monkeypatch, mock, pin="0000")

    assert rc == commands.EXIT_OK
    assert mock.logout_count == 1
    assert mock.close_session_count == 1
    assert mock.finalize_count == 1


def test_list_keys_find_objects_init_error_cleans_up(monkeypatch, capsys):
    """Ошибка C_FindObjectsInit: диагностическое сообщение, cleanup выполнен."""
    mock = ListKeysMock([], None, find_objects_init_rv=0x00000082)

    rc = run_list_keys(monkeypatch, mock, pin="0000")

    out = capsys.readouterr().out
    assert "C_FindObjectsInit вернула ошибку" in out
    assert rc == commands.EXIT_OK
    assert mock.logout_count == 1
    assert mock.close_session_count == 1
    assert mock.finalize_count == 1
