"""Регрессионные тесты на дублирование записей в --list-keys.

Историческая ошибка: второй проход по открытым ключам повторно вызывал
add_object для хэндлов, уже добавленных первым проходом, из-за чего каждый
несматчеванный открытый ключ выводился дважды под разными key-number.
Это рассинхронизировало нумерацию --list-keys с --sign/--delete-key.
"""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import commands
import pkcs11_structs as structs
from key_objects import KeyObjects, key, run_list_keys


def test_list_keys_public_only_no_pin_lists_each_key_once(monkeypatch, capsys):
    """Открытый ключ без парного закрытого выводится один раз, даже без PIN."""
    objects = {
        42: key(structs.CKO_PUBLIC_KEY, b"aaa1"),
    }
    mock = KeyObjects(objects)

    rc = run_list_keys(monkeypatch, mock, pin=None)

    out = capsys.readouterr().out
    assert rc == commands.EXIT_OK
    assert out.count("Ключ №1") == 1
    assert "Ключ №2" not in out
    assert out.count("Открытый ключ") == 1


def test_list_keys_with_pin_orphan_public_listed_once(monkeypatch, capsys):
    """С PIN: пара public+private объединена, сирота-открытый ключ выведен раз."""
    objects = {
        42: key(structs.CKO_PUBLIC_KEY, b"aaa1"),
        43: key(structs.CKO_PUBLIC_KEY, b"bbb2"),
        44: key(structs.CKO_PRIVATE_KEY, b"aaa1"),
    }
    mock = KeyObjects(objects)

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
    objects = {
        42: key(structs.CKO_PUBLIC_KEY, b"aaa1"),
        43: key(structs.CKO_PUBLIC_KEY, b"aaa1"),
    }
    mock = KeyObjects(objects)

    rc = run_list_keys(monkeypatch, mock, pin=None)

    out = capsys.readouterr().out
    assert rc == commands.EXIT_OK
    assert out.count("Ключ №1") == 1
    assert out.count("Ключ №2") == 1
    assert "Ключ №3" not in out


def test_list_keys_resources_released_after_run(monkeypatch, capsys):
    """После команды Logout/CloseSession/Finalize вызваны ровно по одному разу."""
    objects = {
        42: key(structs.CKO_PUBLIC_KEY, b"aaa1"),
        43: key(structs.CKO_PRIVATE_KEY, b"aaa1"),
    }
    mock = KeyObjects(objects)

    rc = run_list_keys(monkeypatch, mock, pin="0000")

    assert rc == commands.EXIT_OK
    assert mock.calls.count("C_Logout") == 1
    assert mock.calls.count("C_CloseSession") == 1
    assert mock.calls.count("C_Finalize") == 1


def test_list_keys_find_objects_init_error_cleans_up(monkeypatch, capsys):
    """Ошибка C_FindObjectsInit: диагностическое сообщение, cleanup выполнен."""
    mock = KeyObjects({}, find_objects_init_rv=0x00000082)

    rc = run_list_keys(monkeypatch, mock, pin="0000")

    out = capsys.readouterr().err
    assert "C_FindObjectsInit вернула ошибку" in out
    assert rc == commands.EXIT_OK
    assert mock.calls.count("C_Logout") == 1
    assert mock.calls.count("C_CloseSession") == 1
    assert mock.calls.count("C_Finalize") == 1
