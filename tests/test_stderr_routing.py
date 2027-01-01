"""Маршрутизация ошибок PKCS#11 в stderr, а не в stdout.

Проверяет, что сообщения о кодах RV (C_Login, C_GenerateKeyPair, C_CreateObject,
C_SignInit, C_Sign) попадают в stderr, stdout остаётся чистым для полезного
вывода, а cleanup сессии (Logout/CloseSession/Finalize) выполняется и после
ошибок, и в последовательностях из нескольких операций.
"""

import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

import commands
import pkcs11_structs as structs
from test_sign import setup_sign_mock

CKR_GENERAL_ERROR = 0x00000005


def make_session_mock(captured, *, login_rv=0, create_object_rv=None):
    """Минимальный мок: сессия, вход, опциональная ошибка C_CreateObject."""
    counters = {"logins": 0, "logout": 0, "close": 0, "create_object": 0}
    captured.update(counters)
    finalized = []

    mock = SimpleNamespace()
    mock.C_Initialize = lambda _: 0

    def finalize(_):
        finalized.append(1)
        return 0

    mock.C_Finalize = finalize

    def open_session(slot, flags, app, notify, session_ptr):
        session_ptr._obj.value = 1
        return 0

    mock.C_OpenSession = open_session

    def login(session, user, pin_ptr, pin_len):
        captured["logins"] += 1
        return login_rv

    mock.C_Login = login

    def logout(session):
        captured["logout"] += 1
        return 0

    mock.C_Logout = logout

    def close_session(session):
        captured["close"] += 1
        return 0

    mock.C_CloseSession = close_session

    def create_object(session, template_ptr, count, handle_ptr):
        captured["create_object"] += 1
        if create_object_rv is not None:
            return create_object_rv
        handle_ptr._obj.value = 100
        return 0

    mock.C_CreateObject = create_object
    mock._finalized = finalized
    return mock


def test_generate_keypair_error_goes_to_stderr(monkeypatch, capsys):
    captured = {}

    def finalize(_):
        captured["finalize"] = captured.get("finalize", 0) + 1
        return 0

    def logout(session):
        captured["logout"] = captured.get("logout", 0) + 1
        return 0

    def close_session(session):
        captured["close"] = captured.get("close", 0) + 1
        return 0

    mock = SimpleNamespace()
    mock.C_Initialize = lambda _: 0
    mock.C_Finalize = finalize
    mock.C_Logout = logout
    mock.C_CloseSession = close_session

    def open_session(slot, flags, app, notify, session_ptr):
        session_ptr._obj.value = 1
        return 0

    mock.C_OpenSession = open_session
    mock.C_Login = lambda *a: 0

    def generate_key_pair(*a):
        captured["generate_calls"] = captured.get("generate_calls", 0) + 1
        return CKR_GENERAL_ERROR

    mock.C_GenerateKeyPair = generate_key_pair
    monkeypatch.setattr(commands, "define_pkcs11_functions", lambda x: None)

    rc = commands.run_command_generate_key_pair(
        mock,
        wallet_id=1,
        pin="0000",
        algorithm="rsa2048",
        cka_id="e2e-err",
        cka_label="e2e-err",
    )

    result = capsys.readouterr()
    assert rc == commands.EXIT_ERROR
    assert captured["generate_calls"] == 1
    assert "Ошибка генерации ключевой пары" in result.err
    assert "0x00000005" in result.err
    assert result.out == ""
    # Cleanup: после ошибки сессия закрыта и библиотека финализирована.
    assert captured["close"] == 1
    assert captured["finalize"] == 1


def test_import_keys_createobject_error_goes_to_stderr(monkeypatch, capsys):
    captured = {}
    mock = make_session_mock(captured, create_object_rv=CKR_GENERAL_ERROR)
    monkeypatch.setattr(commands, "define_pkcs11_functions", lambda x: None)

    words = " ".join(["abandon"] * 24)
    rc = commands.run_command_import_keys(
        mock,
        wallet_id=1,
        pin="0000",
        mnemonic=words,
        cka_id="e2e-err",
        cka_label="e2e-err",
    )

    result = capsys.readouterr()
    assert rc == commands.EXIT_ERROR
    assert captured["create_object"] == 1
    assert "Ошибка создания объекта" in result.err
    assert "0x00000005" in result.err
    assert result.out == ""
    # Cleanup после ошибки: logout, close, finalize по одному разу.
    assert captured["logout"] == 1
    assert captured["close"] == 1
    assert mock._finalized == [1]


def test_import_keys_success_keeps_stdout_clean(monkeypatch, capsys):
    captured = {}
    mock = make_session_mock(captured)
    monkeypatch.setattr(commands, "define_pkcs11_functions", lambda x: None)

    words = " ".join(["abandon"] * 24)
    rc = commands.run_command_import_keys(
        mock,
        wallet_id=1,
        pin="0000",
        mnemonic=words,
        cka_id="e2e-ok",
        cka_label="e2e-ok",
    )

    result = capsys.readouterr()
    assert rc == commands.EXIT_OK
    assert "Мастер-ключ успешно импортирован." in result.out
    assert result.err == ""


def test_sign_signinit_error_goes_to_stderr(monkeypatch, capsys):
    mock, captures = setup_sign_mock(monkeypatch, key_type=structs.CKK_EC)

    def sign_init_error(session, mechanism_ptr, key_handle):
        return CKR_GENERAL_ERROR

    mock.C_SignInit = sign_init_error

    rc = commands.run_command_sign(
        mock,
        wallet_id=1,
        pin="0000",
        key_number=1,
        hash_value="AA" * 32,
    )

    result = capsys.readouterr()
    assert rc == commands.EXIT_ERROR
    assert "C_SignInit вернула ошибку" in result.err
    assert "0x00000005" in result.err
    assert result.out == ""
    # Cleanup после ошибки подписи.
    assert len(captures["logout_calls"]) == 1
    assert len(captures["close_calls"]) == 1


def test_sign_error_goes_to_stderr(monkeypatch, capsys):
    mock, captures = setup_sign_mock(monkeypatch, key_type=structs.CKK_EC)

    def sign_error(session, data_ptr, data_len, signature_ptr, signature_len_ptr):
        return CKR_GENERAL_ERROR

    mock.C_Sign = sign_error

    rc = commands.run_command_sign(
        mock,
        wallet_id=1,
        pin="0000",
        key_number=1,
        hash_value="AA" * 32,
    )

    result = capsys.readouterr()
    assert rc == commands.EXIT_ERROR
    assert "C_Sign вернула ошибку" in result.err
    assert result.out == ""
    assert len(captures["logout_calls"]) == 1
    assert len(captures["close_calls"]) == 1


def test_login_error_goes_to_stderr_and_cleans_up(monkeypatch, capsys):
    captured = {}
    mock = make_session_mock(captured, login_rv=0x000000A0)  # CKR_PIN_INCORRECT
    monkeypatch.setattr(commands, "define_pkcs11_functions", lambda x: None)

    rc = commands.run_command_sign(
        mock,
        wallet_id=1,
        pin="0000",
        key_number=1,
        hash_value="AA" * 32,
    )

    result = capsys.readouterr()
    assert rc == commands.EXIT_ERROR
    assert "C_Login вернула ошибку" in result.err
    assert result.out == ""
    # Вход не выполнен — logout не нужен, но сессия закрыта и библиотека
    # финализирована.
    assert captured["logins"] == 1
    assert captured["logout"] == 0
    assert captured["close"] == 1
    assert mock._finalized == [1]


def test_sign_success_keeps_stdout_clean(monkeypatch, capsys):
    mock, captures = setup_sign_mock(monkeypatch, key_type=structs.CKK_EC)

    rc = commands.run_command_sign(
        mock,
        wallet_id=1,
        pin="0000",
        key_number=1,
        hash_value="AA" * 32,
    )

    result = capsys.readouterr()
    assert rc == commands.EXIT_OK
    assert "Подпись (HEX):" in result.out
    assert "Хэш (HEX):" in result.out
    assert result.err == ""
    assert len(captures["signature_calls"]) == 1


def test_two_sequential_signs_no_stderr_noise(monkeypatch, capsys):
    """Последовательность из нескольких операций: два подписания подряд."""
    for _ in range(2):
        mock, captures = setup_sign_mock(monkeypatch, key_type=structs.CKK_EC)

        rc = commands.run_command_sign(
            mock,
            wallet_id=1,
            pin="0000",
            key_number=1,
            data="hello",
        )

        result = capsys.readouterr()
        assert rc == commands.EXIT_OK
        assert "Подпись (HEX):" in result.out
        assert result.err == ""
        # Каждая операция: login, logout, close по одному разу.
        assert len(captures["login_calls"]) == 1
        assert len(captures["logout_calls"]) == 1
        assert len(captures["close_calls"]) == 1
