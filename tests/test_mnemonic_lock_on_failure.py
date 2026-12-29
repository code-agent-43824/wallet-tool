"""Извлечение мнемоники блокируется и при ошибках её получения.

run_command_generate_key_pair раньше при любой ошибке C_GetAttributeValue
печатал diagnostics и возвращал EXIT_OK, ни разу не попытавшись установить
CKA_VENDOR_BIP39_MNEMONIC_IS_EXTRACTABLE=false: ключ оставался на токене с
извлекаемой мнемонической фразой навсегда. Теперь блокировка выполняется
в любом исходе получения фразы, а собственный сбой блокировки даёт
EXIT_ERROR.
"""

import ctypes
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
import commands
import pkcs11
import pkcs11_structs as structs
from test_generate_keypair import setup

CKR_DEVICE_ERROR = 0x00000030
CKR_TOKEN_WRITE_PROTECTED = 0x00000052
UNAVAILABLE_LEN = ctypes.c_ulong(-1).value


def _finalize_counter(pkcs11_mock):
    finalize_calls = []
    orig_finalize = pkcs11_mock.C_Finalize

    def counting_finalize(arg):
        finalize_calls.append(1)
        return orig_finalize(arg)

    pkcs11_mock.C_Finalize = counting_finalize
    return finalize_calls


def _fail_size_request(pkcs11_mock, rv):
    """Первый вызов C_GetAttributeValue сразу завершается ошибкой."""

    def get_attribute_value(session, obj, attrs_ptr, count):
        return rv

    pkcs11_mock.C_GetAttributeValue = get_attribute_value


def _mark_unavailable(pkcs11_mock):
    """Первый вызов отдаёт CK_UNAVAILABLE_INFORMATION в ulValueLen."""

    def get_attribute_value(session, obj, attrs_ptr, count):
        arr_type = structs.CK_ATTRIBUTE * count
        attrs = ctypes.cast(attrs_ptr, ctypes.POINTER(arr_type)).contents
        for attr in attrs:
            if (
                attr.type == structs.CKA_VENDOR_BIP39_MNEMONIC
                and not attr.pValue
            ):
                attr.ulValueLen = UNAVAILABLE_LEN
        return 0

    pkcs11_mock.C_GetAttributeValue = get_attribute_value


def _fail_set_attribute_value(pkcs11_mock, captured, rv):
    def set_attribute_value(session, obj, attrs_ptr, count):
        arr_type = structs.CK_ATTRIBUTE * count
        attrs = ctypes.cast(attrs_ptr, ctypes.POINTER(arr_type)).contents
        for attr in attrs:
            if attr.type == structs.CKA_VENDOR_BIP39_MNEMONIC_IS_EXTRACTABLE:
                val = ctypes.cast(
                    attr.pValue, ctypes.POINTER(ctypes.c_ubyte)
                ).contents.value
                captured['mnemonic_locked_value'] = val
        return rv

    pkcs11_mock.C_SetAttributeValue = set_attribute_value


def test_lock_attempted_when_retrieval_fails(monkeypatch, capsys):
    """Ошибка C_GetAttributeValue — блокировка всё равно выполнена."""
    captured = {}
    setup(monkeypatch, captured)
    pkcs11_mock = pkcs11.load_pkcs11_lib()
    finalize_calls = _finalize_counter(pkcs11_mock)
    _fail_size_request(pkcs11_mock, CKR_DEVICE_ERROR)

    rc = commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='f1',
        cka_label='fail',
        get_mnemonic=True,
    )

    out = capsys.readouterr()
    assert rc == commands.EXIT_OK
    # Ключевой инвариант: мнемоника заблокирована даже при ошибке получения.
    assert captured['mnemonic_locked_value'] == 0, (
        'мнемоническая фраза осталась извлекаемой на токене после ошибки '
        'получения'
    )
    assert 'Ошибка получения атрибута' in out.err
    assert 'Извлечение мнемонической фразы заблокировано.' in out.err
    # Ресурсы сессии освобождены.
    assert captured['logout_called'] == 1
    assert len(finalize_calls) == 1


def test_lock_attempted_when_attr_unavailable(monkeypatch, capsys):
    """CK_UNAVAILABLE_INFORMATION — блокировка всё равно выполнена."""
    captured = {}
    setup(monkeypatch, captured)
    pkcs11_mock = pkcs11.load_pkcs11_lib()
    _mark_unavailable(pkcs11_mock)

    rc = commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='f2',
        cka_label='sensitive',
        get_mnemonic=True,
    )

    out = capsys.readouterr()
    assert rc == commands.EXIT_OK
    assert captured['mnemonic_locked_value'] == 0, (
        'мнемоническая фраза осталась извлекаемой, когда токен пометил '
        'атрибут недоступным'
    )
    assert 'Мнемоническая фраза недоступна на токене.' in out.err
    assert captured['logout_called'] == 1


def test_lock_failure_returns_error(monkeypatch, capsys):
    """Не удалось ни получить, ни заблокировать мнемонику — EXIT_ERROR."""
    captured = {}
    setup(monkeypatch, captured)
    pkcs11_mock = pkcs11.load_pkcs11_lib()
    finalize_calls = _finalize_counter(pkcs11_mock)
    _fail_size_request(pkcs11_mock, CKR_DEVICE_ERROR)
    _fail_set_attribute_value(pkcs11_mock, captured, CKR_TOKEN_WRITE_PROTECTED)

    rc = commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='f3',
        cka_label='locked-fail',
        get_mnemonic=True,
    )

    out = capsys.readouterr()
    assert rc == commands.EXIT_ERROR
    assert (
        'Заблокировать извлечение мнемонической фразы не удалось' in out.err
    )
    # Даже при ошибке сессия закрыта корректно.
    assert captured['logout_called'] == 1
    assert len(finalize_calls) == 1


def test_lock_failure_on_success_path(monkeypatch, capsys):
    """Фраза получена, но блокировка не удалась — EXIT_ERROR."""
    captured = {}
    setup(monkeypatch, captured)
    pkcs11_mock = pkcs11.load_pkcs11_lib()
    _fail_set_attribute_value(pkcs11_mock, captured, CKR_TOKEN_WRITE_PROTECTED)

    rc = commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='f4',
        cka_label='lock-fail-success',
        get_mnemonic=True,
    )

    out = capsys.readouterr()
    assert rc == commands.EXIT_ERROR
    assert (
        'Ключевая пара создана, но заблокировать извлечение '
        'мнемонической фразы не удалось' in out.err
    )
    assert captured['logout_called'] == 1


def test_failing_then_successful_sequence(monkeypatch, capsys):
    """Последовательность операций: сбой получения с блокировкой, затем успех.

    Первый прогон: мнемонику получить не удалось, но она заблокирована
    (mnemonic_locked_value == 0). Второй прогон со штатным моком: обычный
    успешный путь — фраза напечатана и заблокирована.
    """
    captured = {}
    setup(monkeypatch, captured)
    pkcs11_mock = pkcs11.load_pkcs11_lib()
    finalize_calls = _finalize_counter(pkcs11_mock)
    _fail_size_request(pkcs11_mock, CKR_DEVICE_ERROR)

    rc1 = commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='s1',
        cka_label='seq-fail',
        get_mnemonic=True,
    )
    out1 = capsys.readouterr()
    assert rc1 == commands.EXIT_OK
    assert captured['mnemonic_locked_value'] == 0
    assert 'Извлечение мнемонической фразы заблокировано.' in out1.err

    # Восстанавливаем штатный мок и повторяем операцию.
    from test_generate_keypair import make_pkcs11_mock

    fresh = make_pkcs11_mock(captured)
    pkcs11_mock.C_GetAttributeValue = fresh.C_GetAttributeValue
    pkcs11_mock.C_SetAttributeValue = fresh.C_SetAttributeValue
    _finalize_counter(pkcs11_mock)
    finalize_before_second = len(finalize_calls)

    rc2 = commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='s2',
        cka_label='seq-ok',
        get_mnemonic=True,
    )
    out2 = capsys.readouterr()
    assert rc2 == commands.EXIT_OK
    assert captured['mnemonic_locked_value'] == 0
    assert captured['sample_mnemonic'].decode('utf-8') in out2.out
    # Обе сессии закрыты: logout после сброса счётчика fresh-моком и finalize.
    assert captured['logout_called'] == 1
    assert len(finalize_calls) == finalize_before_second + 1
