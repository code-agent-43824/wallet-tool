"""Регрессионные тесты: объекты без CKA_ID не склеиваются в пару.

Историческая ошибка: add_handle/add_object сравнивали entry['key_id'] == key_id,
и для любых двух объектов без CKA_ID (None или b"") условие было истинным —
открытый ключ одного объекта и закрытый ключ другого отображались как одна
пара в --list-keys, а --delete-key N уничтожал оба как «один» ключ.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import commands
from pkcs11_structs import CKO_PRIVATE_KEY, CKO_PUBLIC_KEY, CKK_EC
from key_objects import KeyObjects, key, run_list_keys


def two_keys(key_id):
    return KeyObjects({42: key(CKO_PUBLIC_KEY, key_id), 43: key(CKO_PRIVATE_KEY, key_id)})


def blocks(out):
    """Разбить вывод --list-keys на блоки записей «Ключ №N»."""
    parts = out.split("Ключ №")
    return ["Ключ №" + p for p in parts[1:]]


def test_list_keys_empty_cka_id_not_paired(monkeypatch, capsys):
    """public и private с пустым CKA_ID — две отдельные записи."""
    mock = two_keys(b"")
    rc = run_list_keys(monkeypatch, mock, pin="0000")
    out = capsys.readouterr().out
    assert rc == commands.EXIT_OK
    bs = blocks(out)
    assert len(bs) == 2
    assert "Открытый ключ" in bs[0] and "Закрытый ключ" not in bs[0]
    assert "Закрытый ключ" in bs[1] and "Открытый ключ" not in bs[1]
    assert mock.calls.count("C_Logout") == 1 and mock.calls.count("C_CloseSession") == 1
    assert mock.calls.count("C_Finalize") == 1


def test_list_keys_missing_cka_id_attr_not_paired(monkeypatch, capsys):
    """CKA_ID отсутствует (токен отвечает ATTRIBUTE_TYPE_INVALID) — не пара."""
    mock = two_keys(None)
    rc = run_list_keys(monkeypatch, mock, pin="0000")
    out = capsys.readouterr().out
    assert rc == commands.EXIT_OK
    bs = blocks(out)
    assert len(bs) == 2
    assert "Открытый ключ" in bs[0] and "Закрытый ключ" not in bs[0]
    assert "Закрытый ключ" in bs[1] and "Открытый ключ" not in bs[1]


def test_list_keys_same_nonempty_id_still_paired(monkeypatch, capsys):
    """Совпадающий непустой CKA_ID по-прежнему образует одну пару."""
    mock = two_keys(b"k1")
    rc = run_list_keys(monkeypatch, mock, pin="0000")
    out = capsys.readouterr().out
    assert rc == commands.EXIT_OK
    bs = blocks(out)
    assert len(bs) == 1
    assert "Открытый ключ" in bs[0] and "Закрытый ключ" in bs[0]


def test_delete_key_number_destroys_only_its_own_keyless_object(monkeypatch):
    """--delete-key 2 (безымянный private) не трогает безымянный public."""
    mock = two_keys(b"")
    mock.install(monkeypatch)
    rc = commands.run_command_delete_key_pair(
        mock, wallet_id=1, pin="0000", key_number=2, force=False
    )
    assert rc == commands.EXIT_OK
    assert mock.destroyed == [43]
    assert mock.calls.count("C_Logout") == 1 and mock.calls.count("C_CloseSession") == 1
    assert mock.calls.count("C_Finalize") == 1


def test_list_then_delete_numbering_consistent(monkeypatch, capsys):
    """Последовательность: list показывает безымянный private как №2, delete №2
    удаляет ровно тот же хэндл; повторный list показывает одну запись."""
    mock = two_keys(b"")
    mock.install(monkeypatch)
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
    mock = two_keys(b"")
    mock.install(monkeypatch)
    rc = commands.run_command_delete_key_pair(
        mock, wallet_id=1, pin="0000", key_number=3, force=False
    )
    assert rc == commands.EXIT_OK
    assert "Ключ с таким номером не найден" in capsys.readouterr().out
    assert mock.destroyed == []


@pytest.mark.parametrize("private_id", [None, b"", b"A"])
def test_public_number_survives_login_sign_and_delete(monkeypatch, capsys, private_id):
    """После входа отдельный закрытый ключ не сдвигает видимый номер B."""
    mock = KeyObjects({
        44: key(CKO_PUBLIC_KEY, b"B", CKK_EC),
        42: key(CKO_PUBLIC_KEY, b""),
        43: key(CKO_PRIVATE_KEY, private_id),
        45: key(CKO_PRIVATE_KEY, b"B", CKK_EC),
    })
    for pin, count in [(None, 2), ("0000", 3)]:
        assert run_list_keys(monkeypatch, mock, pin=pin) == commands.EXIT_OK
        entries = blocks(capsys.readouterr().out)
        assert len(entries) == count
        assert "key-number=2" in entries[1] and "CKA_ID: B" in entries[1]

    # Достаточно проверить выбор объекта, саму подпись не выполняем.
    selected = []

    def sign_init(session, mechanism, handle):
        selected.append(handle.value)
        return 0x06  # CKR_FUNCTION_FAILED

    mock.C_SignInit = sign_init
    assert commands.run_command_sign(
        mock, pin="0000", key_number=2, hash_value="00" * 32
    ) == commands.EXIT_ERROR
    assert selected == [45]
    assert commands.run_command_delete_key_pair(mock, pin="0000", key_number=2) == commands.EXIT_OK
    assert mock.destroyed == [45, 44]
    assert set(mock.objects) == {42, 43}
