import ctypes
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
import commands
import pkcs11
import pkcs11_structs as structs

# OID кривой secp256k1 (1.3.132.0.10) в DER — сверяем литералом, а не константой
# из commands.py, иначе проверка пройдёт при любом её значении.
SECP256K1_OID_DER = bytes((0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x0A))


def make_pkcs11_mock(captured):
    pkcs11_mock = SimpleNamespace()
    pkcs11_mock.C_Initialize = lambda _: 0
    pkcs11_mock.C_Finalize = lambda _: 0

    def open_session(slot, flags, app, notify, session_ptr):
        session_ptr._obj.value = 1
        return 0
    pkcs11_mock.C_OpenSession = open_session
    captured['login_args'] = []
    captured['logout_called'] = 0
    def login(*args, **kwargs):
        captured['login_args'].append(args)
        return 0
    pkcs11_mock.C_Login = login
    def logout(session):
        captured['logout_called'] += 1
        return 0
    pkcs11_mock.C_Logout = logout
    pkcs11_mock.C_CloseSession = lambda session: 0

    captured['mnemonic_size_requests'] = []
    captured['mnemonic_value_requests'] = 0
    captured['mnemonic_locked_value'] = None

    sample_mnemonic = (
        'abandon ability able about above absent absorb abstract absurd abuse access '
        'accident account accuse achieve acid acoustic acquire across act action '
        'actor actress actual'
    ).encode('utf-8')
    captured['sample_mnemonic'] = sample_mnemonic

    def generate_key_pair(session, mech_ptr, pub_tpl, pub_count, priv_tpl, priv_count, pub_h_ptr, priv_h_ptr):
        mech = ctypes.cast(mech_ptr, ctypes.POINTER(structs.CK_MECHANISM)).contents
        captured['mechanism'] = mech.mechanism
        captured['mechanism_parameter'] = mech.pParameter
        if mech.pParameter:
            params = ctypes.cast(
                mech.pParameter,
                ctypes.POINTER(structs.CK_VENDOR_BIP32_WITH_BIP39_KEY_PAIR_GEN_PARAMS),
            ).contents
            captured['mechanism_passphrase_len'] = params.ulPassphraseLen
            captured['mechanism_mnemonic_len'] = params.ulMnemonicLength
            captured['mechanism_passphrase_ptr'] = params.pPassphrase

        def read_attrs(ptr, count, prefix):
            arr_type = structs.CK_ATTRIBUTE * count
            arr = ctypes.cast(ptr, ctypes.POINTER(arr_type)).contents
            for attr in arr:
                if attr.type == structs.CKA_MODULUS_BITS:
                    val = ctypes.cast(attr.pValue, ctypes.POINTER(ctypes.c_ulong)).contents.value
                    captured['modulus_bits'] = val
                elif attr.type in (
                    structs.CKA_TOKEN,
                    structs.CKA_PRIVATE,
                    structs.CKA_VENDOR_BIP39_MNEMONIC_IS_EXTRACTABLE,
                ):
                    val = ctypes.cast(attr.pValue, ctypes.POINTER(ctypes.c_ubyte)).contents.value
                    captured[f'{prefix}_{attr.type}'] = val
                elif attr.type == structs.CKA_KEY_TYPE:
                    val = ctypes.cast(attr.pValue, ctypes.POINTER(ctypes.c_ulong)).contents.value
                    captured[f'{prefix}_{attr.type}'] = val
                elif attr.type in (
                    structs.CKA_ID,
                    structs.CKA_LABEL,
                    structs.CKA_GOSTR3410_PARAMS,
                    structs.CKA_GOSTR3411_PARAMS,
                    structs.CKA_EC_PARAMS,
                ):
                    buf = (ctypes.c_ubyte * attr.ulValueLen).from_address(attr.pValue)
                    captured[f'{prefix}_{attr.type}'] = bytes(buf)

        read_attrs(pub_tpl, pub_count, 'pub')
        read_attrs(priv_tpl, priv_count, 'priv')
        return 0
    pkcs11_mock.C_GenerateKeyPair = generate_key_pair

    def get_attribute_value(session, obj, attrs_ptr, count):
        arr_type = structs.CK_ATTRIBUTE * count
        attrs = ctypes.cast(attrs_ptr, ctypes.POINTER(arr_type)).contents
        for attr in attrs:
            if attr.type == structs.CKA_VENDOR_BIP39_MNEMONIC:
                if not attr.pValue:
                    attr.ulValueLen = len(sample_mnemonic)
                    captured['mnemonic_size_requests'].append(attr.ulValueLen)
                else:
                    ctypes.memmove(attr.pValue, sample_mnemonic, len(sample_mnemonic))
                    captured['mnemonic_value_requests'] += 1
        return 0

    pkcs11_mock.C_GetAttributeValue = get_attribute_value

    def set_attribute_value(session, obj, attrs_ptr, count):
        arr_type = structs.CK_ATTRIBUTE * count
        attrs = ctypes.cast(attrs_ptr, ctypes.POINTER(arr_type)).contents
        for attr in attrs:
            if attr.type == structs.CKA_VENDOR_BIP39_MNEMONIC_IS_EXTRACTABLE:
                val = ctypes.cast(attr.pValue, ctypes.POINTER(ctypes.c_ubyte)).contents.value
                captured['mnemonic_locked_value'] = val
        return 0

    pkcs11_mock.C_SetAttributeValue = set_attribute_value

    return pkcs11_mock


def setup(monkeypatch, captured):
    pkcs11_mock = make_pkcs11_mock(captured)
    monkeypatch.setattr(pkcs11, 'load_pkcs11_lib', lambda: pkcs11_mock)
    monkeypatch.setattr(commands, 'define_pkcs11_functions', lambda x: None)


def test_generate_rsa2048(monkeypatch):
    captured = {}
    setup(monkeypatch, captured)

    commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='rsa2048',
        cka_id='01',
        cka_label='lbl',
    )

    assert captured['mechanism'] == structs.CKM_RSA_PKCS_KEY_PAIR_GEN
    assert captured['modulus_bits'] == 2048
    assert captured['pub_%d' % structs.CKA_TOKEN] == 1
    assert captured['priv_%d' % structs.CKA_PRIVATE] == 1
    assert captured['pub_%d' % structs.CKA_PRIVATE] == 0
    assert captured['pub_%d' % structs.CKA_ID] == b'01'
    assert captured['priv_%d' % structs.CKA_ID] == b'01'
    assert captured['pub_%d' % structs.CKA_LABEL] == b'lbl'
    assert captured['login_args'][0][1] == structs.CKU_USER
    assert captured['priv_%d' % structs.CKA_LABEL] == b'lbl'
    assert captured['logout_called'] == 1


def test_generate_ed25519(monkeypatch):
    captured = {}
    setup(monkeypatch, captured)

    commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='ed25519',
        cka_id='AA',
        cka_label='x',
    )

    assert captured['mechanism'] == structs.CKM_EC_EDWARDS_KEY_PAIR_GEN
    assert captured['pub_%d' % structs.CKA_ID] == b'AA'
    assert captured['priv_%d' % structs.CKA_LABEL] == b'x'
    assert captured['login_args'][0][1] == structs.CKU_USER
    assert captured['logout_called'] == 1


def test_generate_secp256_default(monkeypatch):
    captured = {}
    setup(monkeypatch, captured)

    commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='12',
        cka_label='secp',
    )

    assert captured['mechanism'] == structs.CKM_EC_KEY_PAIR_GEN
    assert not captured['mechanism_parameter']
    assert 'priv_%d' % structs.CKA_VENDOR_BIP39_MNEMONIC_IS_EXTRACTABLE not in captured
    assert captured['pub_%d' % structs.CKA_KEY_TYPE] == structs.CKK_EC
    assert captured['priv_%d' % structs.CKA_KEY_TYPE] == structs.CKK_EC
    assert captured['pub_%d' % structs.CKA_EC_PARAMS] == SECP256K1_OID_DER
    assert captured['logout_called'] == 1


def test_generate_secp256_with_mnemonic(monkeypatch, capsys):
    captured = {}
    setup(monkeypatch, captured)

    commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='12',
        cka_label='secp',
        get_mnemonic=True,
    )

    out = capsys.readouterr().out

    assert captured['mechanism'] == structs.CKM_VENDOR_BIP32_WITH_BIP39_KEY_PAIR_GEN
    assert captured['mechanism_passphrase_len'] == 0
    assert captured['mechanism_mnemonic_len'] == 24
    assert captured['mechanism_passphrase_ptr'] != 0
    assert (
        'priv_%d' % structs.CKA_VENDOR_BIP39_MNEMONIC_IS_EXTRACTABLE not in captured
    )
    assert captured['pub_%d' % structs.CKA_KEY_TYPE] == structs.CKK_VENDOR_BIP32
    assert captured['priv_%d' % structs.CKA_KEY_TYPE] == structs.CKK_VENDOR_BIP32
    assert captured['pub_%d' % structs.CKA_EC_PARAMS] == SECP256K1_OID_DER
    assert captured['mnemonic_size_requests'] == [len(captured['sample_mnemonic'])]
    assert captured['mnemonic_value_requests'] == 1
    assert captured['mnemonic_locked_value'] == 0
    assert 'ЗАПИШИТЕ МНЕМОНИЧЕСКУЮ ФРАЗУ' in out
    assert captured['sample_mnemonic'].decode('utf-8') in out
    assert captured['logout_called'] == 1


def test_generate_mnemonic_wrong_algorithm(monkeypatch, capsys):
    captured = {}
    setup(monkeypatch, captured)

    commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='ed25519',
        cka_id='AA',
        cka_label='x',
        get_mnemonic=True,
    )

    err = capsys.readouterr().err
    assert '--get-mnemonic' in err
    assert captured['login_args'] == []
    assert captured['logout_called'] == 0


def test_generate_missing_id_label(monkeypatch, capsys):
    captured = {}
    setup(monkeypatch, captured)

    commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='ed25519',
        cka_id='',
        cka_label='',
    )

    err = capsys.readouterr().err
    assert 'key-id' in err and 'key-label' in err
    assert captured['login_args'] == []
    assert captured['logout_called'] == 0


def test_generate_gost_params(monkeypatch):
    captured = {}
    setup(monkeypatch, captured)

    commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='gost',
        cka_id='GG',
        cka_label='lbl',
    )

    assert captured['mechanism'] == structs.CKM_GOSTR3410_KEY_PAIR_GEN
    assert 'pub_%d' % structs.CKA_GOSTR3410_PARAMS in captured
    assert 'pub_%d' % structs.CKA_GOSTR3411_PARAMS in captured
    assert 'priv_%d' % structs.CKA_GOSTR3410_PARAMS in captured
    assert 'priv_%d' % structs.CKA_GOSTR3411_PARAMS in captured
    assert captured['login_args'][0][1] == structs.CKU_USER
    assert captured['logout_called'] == 1


def _override_mnemonic_size(pkcs11_mock, captured, size):
    """Подменяет ответ токена на запрос размера мнемоники."""
    finalize_calls = []
    orig_finalize = pkcs11_mock.C_Finalize

    def counting_finalize(arg):
        finalize_calls.append(1)
        return orig_finalize(arg)

    pkcs11_mock.C_Finalize = counting_finalize

    def get_attribute_value(session, obj, attrs_ptr, count):
        arr_type = structs.CK_ATTRIBUTE * count
        attrs = ctypes.cast(attrs_ptr, ctypes.POINTER(arr_type)).contents
        for attr in attrs:
            if attr.type == structs.CKA_VENDOR_BIP39_MNEMONIC and not attr.pValue:
                attr.ulValueLen = size
                captured['mnemonic_size_requests'].append(attr.ulValueLen)
        return 0

    pkcs11_mock.C_GetAttributeValue = get_attribute_value
    return finalize_calls


def test_generate_mnemonic_unavailable_length(monkeypatch, capsys):
    """CK_UNAVAILABLE_INFORMATION не должен приводить к выделению 2**64-1 байт."""
    captured = {}
    setup(monkeypatch, captured)
    pkcs11_mock = pkcs11.load_pkcs11_lib()
    unavailable = ctypes.c_ulong(-1).value
    finalize_calls = _override_mnemonic_size(pkcs11_mock, captured, unavailable)

    rc = commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='12',
        cka_label='secp',
        get_mnemonic=True,
    )

    captured_out = capsys.readouterr()
    # Ключ сгенерирован — операция успешна, но мнемоника недоступна.
    assert rc == commands.EXIT_OK
    assert 'Мнемоническая фраза недоступна на токене.' in captured_out.err
    assert captured['mnemonic_size_requests'] == [unavailable]
    # Второй вызов C_GetAttributeValue (за значением) не выполнялся.
    assert captured['mnemonic_value_requests'] == 0
    assert 'ЗАПИШИТЕ МНЕМОНИЧЕСКУЮ ФРАЗУ' not in captured_out.out
    # Ресурсы сессии освобождены: logout и finalize выполнены.
    assert captured['logout_called'] == 1
    assert len(finalize_calls) == 1
    # Блокировка извлекаемости мнемоники обязательна и при недоступной
    # фразе: иначе ключ останется на токене с извлекаемой мнемоникой.
    assert captured['mnemonic_locked_value'] == 0


def test_generate_mnemonic_zero_length_still_clean(monkeypatch, capsys):
    """Нулевая длина мнемоники — прежнее поведение без краха и с cleanup."""
    captured = {}
    setup(monkeypatch, captured)
    pkcs11_mock = pkcs11.load_pkcs11_lib()
    finalize_calls = _override_mnemonic_size(pkcs11_mock, captured, 0)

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
    assert 'Мнемоническая фраза не возвращена токеном.' in captured_out.err
    assert captured['mnemonic_value_requests'] == 0
    assert captured['logout_called'] == 1
    assert len(finalize_calls) == 1


def _override_mnemonic_lock(pkcs11_mock, captured, results):
    """Подменяет ответ токена на блокировку извлечения мнемоники.

    results — список кодов возврата, выдаваемых по порядку на каждый
    вызов C_SetAttributeValue.
    """
    results = list(results)
    lock_values = []

    def set_attribute_value(session, obj, attrs_ptr, count):
        arr_type = structs.CK_ATTRIBUTE * count
        attrs = ctypes.cast(attrs_ptr, ctypes.POINTER(arr_type)).contents
        for attr in attrs:
            if attr.type == structs.CKA_VENDOR_BIP39_MNEMONIC_IS_EXTRACTABLE:
                val = ctypes.cast(attr.pValue, ctypes.POINTER(ctypes.c_ubyte)).contents.value
                lock_values.append(val)
        return results.pop(0)

    pkcs11_mock.C_SetAttributeValue = set_attribute_value
    captured['mnemonic_locked_value'] = lock_values
    return lock_values


def _capture_mnemonic_buffer(pkcs11_mock, captured):
    """Запоминает указатель и длину буфера мнемоники для проверки затирания."""

    def get_attribute_value(session, obj, attrs_ptr, count):
        arr_type = structs.CK_ATTRIBUTE * count
        attrs = ctypes.cast(attrs_ptr, ctypes.POINTER(arr_type)).contents
        for attr in attrs:
            if attr.type == structs.CKA_VENDOR_BIP39_MNEMONIC:
                if not attr.pValue:
                    attr.ulValueLen = len(captured['sample_mnemonic'])
                    captured['mnemonic_size_requests'].append(attr.ulValueLen)
                else:
                    captured['mnemonic_buf_ptr'] = attr.pValue
                    captured['mnemonic_buf_len'] = attr.ulValueLen
                    ctypes.memmove(attr.pValue, captured['sample_mnemonic'], attr.ulValueLen)
                    captured['mnemonic_value_requests'] += 1
        return 0

    pkcs11_mock.C_GetAttributeValue = get_attribute_value


def test_generate_mnemonic_lock_failure_returns_error(monkeypatch, capsys):
    """Не удалось запретить извлечение мнемоники — EXIT_ERROR, а не успех."""
    captured = {}
    setup(monkeypatch, captured)
    pkcs11_mock = pkcs11.load_pkcs11_lib()
    _override_mnemonic_lock(pkcs11_mock, captured, [0x00000006])  # CKR_FUNCTION_FAILED
    _capture_mnemonic_buffer(pkcs11_mock, captured)

    rc = commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='12',
        cka_label='secp',
        get_mnemonic=True,
    )

    captured_out = capsys.readouterr()
    assert rc == commands.EXIT_ERROR
    assert 'мнемоническ' in captured_out.err.lower()
    # Фраза уже выведена — пользователь должен успеть её записать.
    assert 'ЗАПИШИТЕ МНЕМОНИЧЕСКУЮ ФРАЗУ' in captured_out.out
    assert captured['mnemonic_locked_value'] == [0]
    # Ресурсы: сессия закрыта, буфер мнемоники затёрт.
    assert captured['logout_called'] == 1
    buf = bytes(ctypes.string_at(captured['mnemonic_buf_ptr'], captured['mnemonic_buf_len']))
    assert buf == b'\x00' * captured['mnemonic_buf_len']


def test_generate_mnemonic_lock_failure_then_success(monkeypatch, capsys):
    """Сбой блокировки мнемоники и повторная генерация — независимые операции."""
    captured = {}
    setup(monkeypatch, captured)
    pkcs11_mock = pkcs11.load_pkcs11_lib()
    # Первая операция — ошибка токена, вторая — успех.
    _override_mnemonic_lock(pkcs11_mock, captured, [0x00000006, 0])

    rc1 = commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='12',
        cka_label='secp',
        get_mnemonic=True,
    )
    rc2 = commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='12',
        cka_label='secp',
        get_mnemonic=True,
    )

    capsys.readouterr()
    assert rc1 == commands.EXIT_ERROR
    assert rc2 == commands.EXIT_OK
    assert captured['mnemonic_locked_value'] == [0, 0]
    # Две полные сессии независимо от исхода каждой.
    assert captured['logout_called'] == 2
    assert len(captured['login_args']) == 2
    assert captured['mnemonic_size_requests'] == [
        len(captured['sample_mnemonic'])
    ] * 2


def test_generate_mnemonic_two_sequential_operations(monkeypatch, capsys):
    """Две генерации с мнемоникой подряд — без утечек состояния между вызовами."""
    captured = {}
    setup(monkeypatch, captured)

    for _ in range(2):
        rc = commands.generate_key_pair(
            wallet_id=1,
            pin='1111',
            algorithm='secp256',
            cka_id='12',
            cka_label='secp',
            get_mnemonic=True,
        )
        assert rc == commands.EXIT_OK

    out = capsys.readouterr().out
    # Каждая операция: запрос размера + запрос значения + блокировка.
    assert captured['mnemonic_size_requests'] == [
        len(captured['sample_mnemonic'])
    ] * 2
    assert captured['mnemonic_value_requests'] == 2
    assert out.count('ЗАПИШИТЕ МНЕМОНИЧЕСКУЮ ФРАЗУ') == 2
    assert out.count(captured['sample_mnemonic'].decode('utf-8')) == 2
    # Две полные сессии: по одному login/logout на каждую.
    assert captured['logout_called'] == 2
    assert len(captured['login_args']) == 2


def _override_mnemonic_value_length(pkcs11_mock, captured, value_length):
    """Подменяет ответ токена на ВТОРОЙ вызов C_GetAttributeValue (запрос значения).

    Первый вызов (запрос размера) ведёт себя как в базовом моке; на втором
    вызове токен возвращает CKR_OK, но подставляет указанную длину.
    """

    def get_attribute_value(session, obj, attrs_ptr, count):
        arr_type = structs.CK_ATTRIBUTE * count
        attrs = ctypes.cast(attrs_ptr, ctypes.POINTER(arr_type)).contents
        for attr in attrs:
            if attr.type == structs.CKA_VENDOR_BIP39_MNEMONIC:
                if not attr.pValue:
                    attr.ulValueLen = len(captured['sample_mnemonic'])
                    captured['mnemonic_size_requests'].append(attr.ulValueLen)
                else:
                    attr.ulValueLen = value_length
                    captured['mnemonic_value_requests'] += 1
        return 0

    pkcs11_mock.C_GetAttributeValue = get_attribute_value


def _counting_finalize(pkcs11_mock):
    finalize_calls = []
    orig_finalize = pkcs11_mock.C_Finalize

    def counting_finalize(arg):
        finalize_calls.append(1)
        return orig_finalize(arg)

    pkcs11_mock.C_Finalize = counting_finalize
    return finalize_calls


def test_generate_mnemonic_second_call_unavailable_length(monkeypatch, capsys):
    """Гонка: атрибут недоступен на ВТОРОМ вызове (CKR_OK + unavailable length).

    Раньше string_at с длиной 2**64-1 падал необработанным MemoryError вместо
    диагностического сообщения. Ожидание: сообщение в stderr, мнемоника не
    печатается, ресурсы сессии освобождены (logout и finalize).
    """
    captured = {}
    setup(monkeypatch, captured)
    pkcs11_mock = pkcs11.load_pkcs11_lib()
    finalize_calls = _counting_finalize(pkcs11_mock)
    unavailable = ctypes.c_ulong(-1).value
    _override_mnemonic_value_length(pkcs11_mock, captured, unavailable)

    rc = commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='12',
        cka_label='secp',
        get_mnemonic=True,
    )

    captured_out = capsys.readouterr()
    # Ключ сгенерирован — операция успешна, но мнемоника не прочитана
    # (консистентно с поведением при unavailable на первом вызове).
    assert rc == commands.EXIT_OK
    assert 'Мнемоническая фраза недоступна на токене.' in captured_out.err
    assert 'ЗАПИШИТЕ МНЕМОНИЧЕСКУЮ ФРАЗУ' not in captured_out.out
    assert captured['mnemonic_value_requests'] == 1
    # Очистка ресурсов: logout и finalize выполнены ровно один раз.
    assert captured['logout_called'] == 1
    assert len(finalize_calls) == 1
    # Блокировка извлекаемости выполняется и когда значение не читалось:
    # она не требует чтения мнемоники и защищает ключ от извлечения фразы.
    assert captured['mnemonic_locked_value'] == 0


def test_generate_mnemonic_oversized_length_then_recovery(monkeypatch, capsys):
    """Завышенная длина на втором вызове отклоняется; следующая операция штатна.

    Последовательность из двух операций: первая получает некорректную длину
    (больше выделенного буфера), вторая — нормальный ответ токена. Проверяем,
    что после отказной ветки не остаётся испорченного состояния.
    """
    captured = {}
    setup(monkeypatch, captured)
    pkcs11_mock = pkcs11.load_pkcs11_lib()
    finalize_calls = _counting_finalize(pkcs11_mock)
    _override_mnemonic_value_length(
        pkcs11_mock, captured, len(captured['sample_mnemonic']) + 100
    )

    rc1 = commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='12',
        cka_label='secp',
        get_mnemonic=True,
    )

    out1 = capsys.readouterr()
    assert rc1 == commands.EXIT_OK
    assert 'Мнемоническая фраза недоступна на токене.' in out1.err
    assert 'ЗАПИШИТЕ МНЕМОНИЧЕСКУЮ ФРАЗУ' not in out1.out
    assert captured['logout_called'] == 1
    assert len(finalize_calls) == 1

    # Вторая операция с обычным моком: поведение не изменилось.
    captured2 = {}
    setup(monkeypatch, captured2)

    rc2 = commands.generate_key_pair(
        wallet_id=1,
        pin='1111',
        algorithm='secp256',
        cka_id='13',
        cka_label='secp2',
        get_mnemonic=True,
    )

    out2 = capsys.readouterr()
    assert rc2 == commands.EXIT_OK
    assert 'ЗАПИШИТЕ МНЕМОНИЧЕСКУЮ ФРАЗУ' in out2.out
    assert captured2['sample_mnemonic'].decode('utf-8') in out2.out
    assert captured2['mnemonic_locked_value'] == 0
    assert captured2['logout_called'] == 1
