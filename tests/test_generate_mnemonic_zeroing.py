"""Мнемоническая фраза не должна оставаться в памяти при ошибках получения.

run_command_generate_key_pair дважды вызывает C_GetAttributeValue: сначала за
размером, затем за значением. Если второй вызов завершается ошибкой или
возвращает изменившуюся/недоступную длину, буфер mnemonic_buf уже содержит
(целиком или частично) мнемоническую фразу — она обязана быть затёрта нулями,
как это делается в успешной ветке и в run_command_import_keys.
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


def _spy_memset(monkeypatch, recorded):
    """Подменяет ctypes.memset шпионом, фиксирующим содержимое ДО затирания."""
    real_memset = ctypes.memset

    def spy(dst, value, size):
        try:
            content = ctypes.string_at(dst, size)
        except Exception:
            content = None
        recorded.append((content, size))
        return real_memset(dst, value, size)

    monkeypatch.setattr(ctypes, 'memset', spy)


def _fail_on_value_request(pkcs11_mock, captured, rv):
    """Первый вызов отдаёт размер, второй — возвращает ошибку, записав данные."""

    def get_attribute_value(session, obj, attrs_ptr, count):
        arr_type = structs.CK_ATTRIBUTE * count
        attrs = ctypes.cast(attrs_ptr, ctypes.POINTER(arr_type)).contents
        for attr in attrs:
            if attr.type == structs.CKA_VENDOR_BIP39_MNEMONIC:
                if not attr.pValue:
                    attr.ulValueLen = len(captured['sample_mnemonic'])
                    captured['mnemonic_size_requests'].append(attr.ulValueLen)
                else:
                    # Токен успел частично скопировать данные, затем упал.
                    ctypes.memmove(
                        attr.pValue, captured['sample_mnemonic'],
                        len(captured['sample_mnemonic']),
                    )
                    captured['mnemonic_value_requests'] += 1
                    return rv
        return 0

    pkcs11_mock.C_GetAttributeValue = get_attribute_value


def _grow_length_on_value_request(pkcs11_mock, captured):
    """Второй вызов возвращает CKR_OK, но длина выросла (данные уже записаны)."""

    def get_attribute_value(session, obj, attrs_ptr, count):
        arr_type = structs.CK_ATTRIBUTE * count
        attrs = ctypes.cast(attrs_ptr, ctypes.POINTER(arr_type)).contents
        for attr in attrs:
            if attr.type == structs.CKA_VENDOR_BIP39_MNEMONIC:
                if not attr.pValue:
                    attr.ulValueLen = len(captured['sample_mnemonic'])
                    captured['mnemonic_size_requests'].append(attr.ulValueLen)
                else:
                    ctypes.memmove(
                        attr.pValue, captured['sample_mnemonic'],
                        len(captured['sample_mnemonic']),
                    )
                    captured['mnemonic_value_requests'] += 1
                    # Имитируем изменение длины уже после записи в буфер.
                    attr.ulValueLen = len(captured['sample_mnemonic']) + 16
        return 0

    pkcs11_mock.C_GetAttributeValue = get_attribute_value


def _finalize_counter(pkcs11_mock):
    finalize_calls = []
    orig_finalize = pkcs11_mock.C_Finalize

    def counting_finalize(arg):
        finalize_calls.append(1)
        return orig_finalize(arg)

    pkcs11_mock.C_Finalize = counting_finalize
    return finalize_calls


def test_mnemonic_zeroed_on_second_call_error(monkeypatch, capsys):
    """Ошибка второго C_GetAttributeValue — мнемоника затёрта в памяти."""
    captured = {}
    setup(monkeypatch, captured)
    pkcs11_mock = pkcs11.load_pkcs11_lib()
    finalize_calls = _finalize_counter(pkcs11_mock)
    _fail_on_value_request(pkcs11_mock, captured, CKR_DEVICE_ERROR)
    recorded = []
    _spy_memset(monkeypatch, recorded)

    rc = commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='12',
        cka_label='secp',
        get_mnemonic=True,
    )

    captured_out = capsys.readouterr()
    assert rc == commands.EXIT_OK
    assert 'Ошибка получения атрибута' in captured_out.err
    assert captured['mnemonic_value_requests'] == 1
    # Мнемоника была затёрта: memset получил именно её содержимое.
    zeroing = [r for r in recorded if r[0] == captured['sample_mnemonic']]
    assert zeroing, (
        'Мнемоническая фраза осталась в памяти: memset по буферу с ней '
        'не вызывался (записи memset: %d)' % len(recorded)
    )
    assert zeroing[0][1] == len(captured['sample_mnemonic'])
    # Ресурсы сессии освобождены.
    assert captured['logout_called'] == 1
    assert len(finalize_calls) == 1
    assert 'ЗАПИШИТЕ МНЕМОНИЧЕСКУЮ ФРАЗУ' not in captured_out.out


def test_mnemonic_zeroed_on_length_change(monkeypatch, capsys):
    """Выросшая длина на втором вызове — мнемоника затёрта в памяти."""
    captured = {}
    setup(monkeypatch, captured)
    pkcs11_mock = pkcs11.load_pkcs11_lib()
    finalize_calls = _finalize_counter(pkcs11_mock)
    _grow_length_on_value_request(pkcs11_mock, captured)
    recorded = []
    _spy_memset(monkeypatch, recorded)

    rc = commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='12',
        cka_label='secp',
        get_mnemonic=True,
    )

    captured_out = capsys.readouterr()
    assert rc == commands.EXIT_OK
    assert 'Мнемоническая фраза недоступна на токене.' in captured_out.err
    assert captured['mnemonic_value_requests'] == 1
    zeroing = [r for r in recorded if r[0] == captured['sample_mnemonic']]
    assert zeroing, (
        'Мнемоническая фраза осталась в памяти: memset по буферу с ней '
        'не вызывался (записи memset: %d)' % len(recorded)
    )
    assert captured['logout_called'] == 1
    assert len(finalize_calls) == 1


def test_mnemonic_zeroed_then_success_in_sequence(monkeypatch, capsys):
    """Последовательность операций: сбой получения, затем успешная генерация.

    Первый прогон затирает мнемонику при ошибке; второй — обычный успешный
    путь: мнемоника напечатана, буфер затёрт, извлекаемость заблокирована.
    """
    captured = {}
    setup(monkeypatch, captured)
    pkcs11_mock = pkcs11.load_pkcs11_lib()
    finalize_calls = _finalize_counter(pkcs11_mock)
    _fail_on_value_request(pkcs11_mock, captured, CKR_DEVICE_ERROR)
    recorded = []
    _spy_memset(monkeypatch, recorded)

    rc1 = commands.generate_key_pair(
        wallet_id=1, pin='1111', algorithm='secp256',
        cka_id='e1', cka_label='fail', get_mnemonic=True,
    )
    assert rc1 == commands.EXIT_OK
    failed_zeroing = [r for r in recorded if r[0] == captured['sample_mnemonic']]
    assert failed_zeroing, 'после сбоя мнемоника не затёрта'

    # Восстанавливаем штатный мок (успешный путь) и повторяем операцию.
    from test_generate_keypair import make_pkcs11_mock
    fresh = make_pkcs11_mock(captured)
    pkcs11_mock.C_GetAttributeValue = fresh.C_GetAttributeValue
    pkcs11_mock.C_SetAttributeValue = fresh.C_SetAttributeValue
    # make_pkcs11_mock сбрасывает captured['logout_called'] и подменяет
    # C_Finalize — заново оборачиваем finalize и учитываем это в ожиданиях.
    _finalize_counter(pkcs11_mock)
    finalize_before_second = len(finalize_calls)

    rc2 = commands.generate_key_pair(
        wallet_id=1, pin='1111', algorithm='secp256',
        cka_id='e2', cka_label='ok', get_mnemonic=True,
    )
    captured_out = capsys.readouterr()
    assert rc2 == commands.EXIT_OK
    assert captured['mnemonic_locked_value'] == 0
    assert (
        captured['sample_mnemonic'].decode('utf-8') in captured_out.out
    )
    success_zeroing = [r for r in recorded if r[0] == captured['sample_mnemonic']]
    assert len(success_zeroing) >= 2, (
        'ожидались затирания в обоих прогонах (ошибка и успех), получено: %d'
        % len(success_zeroing)
    )
    # Вторая сессия: logout (после сброса счётчика fresh-моком) и finalize.
    assert captured['logout_called'] == 1
    assert len(finalize_calls) == finalize_before_second + 1
