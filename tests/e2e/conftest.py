"""E2E-тесты wallet-tool на реальном токене Рутокен Wallet (по SSH).

Запускаются ЯВНО (обычный `pytest` в корне репо их пропускает):

    WT_SSH=tp1 python -m pytest tests/e2e -v

Переменные окружения (стенд незахардкожен):
    WT_SSH       ssh-цель: алиас из ~/.ssh/config или user@host. ОБЯЗАТЕЛЬНА.
    WT_SERIAL    серийный номер ожидаемого токена или "auto" — первый найденный
                 кошелёк. Default: auto.
    WT_PIN       пользовательский PIN токена. Default: 12345678 (заводской).
    WT_TOOL_DIR  каталог на удалённой машине с main + libwtpkcs11ecp.so.
                 Default: /tmp/wallet-tool-test.
    WT_SLOT      задать слот PKCS#11 вручную (иначе резолвится по --list-wallets).

Пример нестандартного стенда:
    WT_SSH=machine15 WT_SERIAL=475f60d1 WT_PIN=12345678 \
    WT_TOOL_DIR=/opt/wallet-tool python -m pytest tests/e2e -v

Тесты возвращают токен в исходное состояние: перед сессией и после неё все
объекты стираются (--delete-key --force), поэтому пригодны только для
тестовых токенов без важных данных. Неверный PIN вводится не более одного
раза за прогон (счётчик попыток восстанавливается последующим успешным
входом).
"""

import os
import re
import shlex
import subprocess
import time
import uuid

import pytest

# --- Конфигурация стенда (env → значения по умолчанию) -----------------------

WT_SSH = os.environ.get("WT_SSH", "")
WT_SERIAL = os.environ.get("WT_SERIAL", "auto")
WT_PIN = os.environ.get("WT_PIN", "12345678")
WT_TOOL_DIR = os.environ.get("WT_TOOL_DIR", "/tmp/wallet-tool-test")
WT_SLOT = os.environ.get("WT_SLOT", "")


def ssh_run(script, timeout=180, stdin_text=None):
    """Выполнить shell-строку на машине WT_SSH, вернуть (rc, stdout, stderr)."""
    proc = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", WT_SSH, script],
        capture_output=True,
        text=True,
        timeout=timeout,
        input=stdin_text,
    )
    return proc.returncode, proc.stdout, proc.stderr


def remote_tool(args):
    """Запустить ./main на удалённой машине; вернуть (rc, output)."""
    script = (
        f"cd {shlex.quote(WT_TOOL_DIR)} && ./main "
        + " ".join(shlex.quote(str(a)) for a in args)
    )
    rc, out, err = ssh_run(script)
    return rc, out + err


# --- Скип e2e при обычном прогоне репо ---------------------------------------


def pytest_collection_modifyitems(config, items):
    e2e_items = [i for i in items if os.sep + "e2e" + os.sep in str(i.fspath)]
    if not e2e_items:
        return
    args = [str(a) for a in config.args]
    explicit = any(re.search(r"(^|/)tests/e2e(/|$)", a) for a in args)
    if not explicit:
        skip = pytest.mark.skip(
            reason="E2E-тесты требуют живой стенд; запускать явно: "
            "WT_SSH=<host> pytest tests/e2e"
        )
        for item in e2e_items:
            item.add_marker(skip)


# --- Фикстуры ----------------------------------------------------------------


def force_delete_all(wallet):
    """Стереть ВСЕ объекты токена (--delete-key --force).

    Токен фиксирует изменения асинхронно: после команды ждём, пока
    листинг действительно опустеет.
    """
    rc, out = remote_tool(
        ["--delete-key", "--force", "--wallet-id", str(wallet["slot"]), "--pin", WT_PIN]
    )
    assert rc == 0, f"--delete-key --force упал: {out}"
    deadline = time.monotonic() + 20
    listing = ""
    while True:
        rc, listing = remote_tool(
            ["--list-keys", "--wallet-id", str(wallet["slot"]), "--pin", WT_PIN]
        )
        if rc == 0 and "Ключ №" not in listing:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"токен не опустел за 20с после --force: {listing}")
        time.sleep(1.0)


@pytest.fixture(scope="session")
def wallet():
    """Резолв слота токена по серийнику (или первый найденный при 'auto').

    Перед сессией токен стирается целиком (исходное состояние), после
    сессии — стирается ещё раз (гарантированная чистка независимо от
    результата тестов).
    """
    if not WT_SSH:
        pytest.skip("WT_SSH не задана — укажите ssh-цель стенда, напр. WT_SSH=tp1")
    if WT_SLOT:
        resolved = {"slot": int(WT_SLOT), "serial": "(задан вручную)"}
        force_delete_all(resolved)
        yield resolved
        force_delete_all(resolved)
        return

    rc, out = remote_tool(["--list-wallets"])
    wallets = re.findall(
        r"Кошелёк в слоте (\d+):.*?Серийный номер:\s*(\S+)", out, re.S
    )
    if not wallets:
        pytest.skip(f"На {WT_SSH}:{WT_TOOL_DIR} токенов не найдено")
    if WT_SERIAL == "auto":
        slot, serial = wallets[0]
    else:
        match = [(s, sn) for s, sn in wallets if sn == WT_SERIAL]
        if not match:
            found = ", ".join(sn for _, sn in wallets)
            pytest.skip(
                f"Токен с serial {WT_SERIAL} не найден (на стенде: {found})"
            )
        slot, serial = match[0]
    resolved = {"slot": int(slot), "serial": serial}
    force_delete_all(resolved)
    yield resolved
    force_delete_all(resolved)


@pytest.fixture(scope="session")
def tool_ready(wallet):
    """./main работоспособен на стенде (--library-info)."""
    rc, out = remote_tool(["--library-info"])
    assert rc == 0, f"--library-info упал: {out}"
    assert "Cryptoki Version" in out, f"Неожиданный вывод --library-info: {out}"
    return True


@pytest.fixture()
def unique_key():
    """Уникальные CKA_ID/CKA_LABEL для создаваемого ключа."""
    tag = uuid.uuid4().hex[:8]
    return {"id": f"e2e-{tag}", "label": f"wt-e2e-{tag}"}


# --- Хелперы работы с ключами ------------------------------------------------


def list_keys(wallet):
    rc, out = remote_tool(
        ["--list-keys", "--wallet-id", str(wallet["slot"]), "--pin", WT_PIN]
    )
    assert rc == 0, f"--list-keys упал: {out}"
    return out


def key_number_by_id(out, key_id):
    """Номер ключа (key-number) по CKA_ID из вывода --list-keys, или None."""
    for block in out.split("Ключ №")[1:]:
        m = re.match(r"\d+ \(key-number=(\d+)\)", block)
        if m and re.search(rf"CKA_ID: {re.escape(key_id)}\s*$", block, re.M):
            return int(m.group(1))
    return None


def wait_key_state(wallet, key_id, present=True, timeout=20, interval=1.0):
    """Дождаться появления/исчезновения ключа в листинге.

    Токен фиксирует изменения асинхронно: сразу после generate/delete
    повторный --list-keys из новой сессии иногда возвращает устаревший
    список. Опрашиваем с интервалом до timeout секунд.
    """
    deadline = time.monotonic() + timeout
    last = ""
    while True:
        out = list_keys(wallet)
        if (key_number_by_id(out, key_id) is not None) == present:
            return out
        last = out
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"ключ {key_id!r} не {'появился' if present else 'исчез'} "
                f"за {timeout}с; последний листинг: {last}"
            )
        time.sleep(interval)


def generate_key(wallet, key):
    rc, out = remote_tool(
        [
            "--generate-key", "secp256",
            "--wallet-id", str(wallet["slot"]),
            "--pin", WT_PIN,
            "--key-id", key["id"],
            "--key-label", key["label"],
        ]
    )
    assert rc == 0 and "успешно сгенерирована" in out, f"generate-key упал: {out}"


def cleanup_key(wallet, key):
    """Удалить тестовый ключ, если он остался на токене (best effort)."""
    try:
        out = list_keys(wallet)
        num = key_number_by_id(out, key["id"])
        if num is not None:
            remote_tool(
                [
                    "--delete-key", "--key-number", str(num),
                    "--wallet-id", str(wallet["slot"]),
                    "--pin", WT_PIN,
                ]
            )
    except Exception:  # noqa: BLE001 — cleanup не должен маскировать результат теста
        pass


# Выполняется на машине стенда: извлекает CKA_EC_POINT пабкея из токена,
# распаковывает сжатую P-256 точку, кодирует подпись (raw r||s) в DER и
# проверяет openssl'ом против SHA-256 хэша данных.
VERIFY_PY = r"""
import binascii, ctypes, subprocess, sys

slot, pin, key_id_hex, sig_hex = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
data = sys.argv[5].encode()

lib = ctypes.CDLL("./libwtpkcs11ecp.so")
CKR_OK, CKA_CLASS, CKA_ID, CKA_EC_POINT = 0, 0, 0x102, 0x181
CKO_PUBLIC_KEY, CKU_USER, CKF_SESSION = 2, 1, 2 | 4

class CK_ATTRIBUTE(ctypes.Structure):
    _fields_ = [("type", ctypes.c_ulong), ("pValue", ctypes.c_void_p),
                ("ulValueLen", ctypes.c_ulong)]

def pv(arr):
    return ctypes.cast(arr, ctypes.c_void_p)

def fn(name, *args):
    f = getattr(lib, name); f.restype = ctypes.c_ulong; f.argtypes = list(args)
    return f

C_Initialize = fn("C_Initialize", ctypes.c_void_p)
C_OpenSession = fn("C_OpenSession", ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
                   ctypes.c_void_p, ctypes.c_void_p)
C_Login = fn("C_Login", ctypes.c_ulong, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong)
C_Logout = fn("C_Logout", ctypes.c_ulong)
C_CloseSession = fn("C_CloseSession", ctypes.c_ulong)
C_Finalize = fn("C_Finalize", ctypes.c_void_p)
C_FindObjectsInit = fn("C_FindObjectsInit", ctypes.c_ulong,
                       ctypes.POINTER(CK_ATTRIBUTE), ctypes.c_ulong)
C_FindObjects = fn("C_FindObjects", ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong),
                   ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong))
C_FindObjectsFinal = fn("C_FindObjectsFinal", ctypes.c_ulong)
C_GetAttributeValue = fn("C_GetAttributeValue", ctypes.c_ulong, ctypes.c_ulong,
                         ctypes.POINTER(CK_ATTRIBUTE), ctypes.c_ulong)

def get_attr(sess, obj, attr_type):
    t = (CK_ATTRIBUTE * 1)(CK_ATTRIBUTE(attr_type, None, 0))
    C_GetAttributeValue(sess, obj, t, 1)
    buf = ctypes.create_string_buffer(int(t[0].ulValueLen))
    t[0].pValue = ctypes.cast(buf, ctypes.c_void_p)
    t[0].ulValueLen = len(buf)
    assert C_GetAttributeValue(sess, obj, t, 1) == CKR_OK
    return buf.raw[: t[0].ulValueLen]

assert C_Initialize(None) == CKR_OK
sess = ctypes.c_ulong()
assert C_OpenSession(slot, CKF_SESSION, None, None, ctypes.byref(sess)) == CKR_OK
assert C_Login(sess, CKU_USER, pin.encode(), len(pin)) == CKR_OK

tmpl = (CK_ATTRIBUTE * 2)(
    CK_ATTRIBUTE(CKA_CLASS, pv((ctypes.c_ulong * 1)(CKO_PUBLIC_KEY)), 8),
    CK_ATTRIBUTE(CKA_ID, pv(ctypes.create_string_buffer(
        bytes.fromhex(key_id_hex), len(bytes.fromhex(key_id_hex)) + 1)),
        len(bytes.fromhex(key_id_hex))),
)
assert C_FindObjectsInit(sess, tmpl, 2) == CKR_OK
objs = (ctypes.c_ulong * 8)()
cnt = ctypes.c_ulong()
assert C_FindObjects(sess, objs, 8, ctypes.byref(cnt)) == CKR_OK
C_FindObjectsFinal(sess)
assert cnt.value == 1, f"ожидался 1 пабкей, найдено {cnt.value}"

ec_point = get_attr(sess, objs[0], CKA_EC_POINT)
point = ec_point[2:2 + ec_point[1]] if ec_point[0] == 0x04 else ec_point
if len(point) == 65 and point[0] == 0x04:
    pub = point  # несжатая точка
elif len(point) == 33:
    # Распаковка сжатой точки secp256r1
    pfx, x = point[0], int.from_bytes(point[1:], "big")
    P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
    A, B = -3 % P, 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
    y = pow((x * x * x + A * x + B) % P, (P + 1) // 4, P)
    if (y & 1) != (pfx & 1):
        y = P - y
    pub = b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
else:
    raise SystemExit(f"неожиданная длина EC-точки: {len(point)}")

def tlv(tag, body):
    ln = len(body)
    lenb = bytes([ln]) if ln < 128 else bytes([0x81, ln])
    return bytes([tag]) + lenb + body

alg = tlv(0x30, bytes.fromhex("06072a8648ce3d0201") + bytes.fromhex("06082a8648ce3d030107"))
spki = tlv(0x30, alg + tlv(0x03, b"\x00" + pub))

sig = binascii.unhexlify(sig_hex)
assert len(sig) == 64, f"неожиданная длина подписи: {len(sig)}"
def der_int(b):
    b = b.lstrip(b"\x00")
    if not b or b[0] & 0x80:
        b = b"\x00" + b
    return b
rr, ss = der_int(sig[:32]), der_int(sig[32:])
body = b"\x02" + bytes([len(rr)]) + rr + b"\x02" + bytes([len(ss)]) + ss
sig_der = tlv(0x30, body)

open("e2e_pub.der", "wb").write(spki)
open("e2e_data.bin", "wb").write(data)
open("e2e_sig.der", "wb").write(sig_der)
res = subprocess.run(
    ["openssl", "dgst", "-sha256", "-verify", "e2e_pub.der",
     "-signature", "e2e_sig.der", "e2e_data.bin"],
    capture_output=True, text=True,
)
print("E2E-VERIFY:", "OK" if "Verified OK" in res.stdout else "FAIL")
sys.exit(0 if "Verified OK" in res.stdout else 1)
"""


def verify_signature_remotely(wallet, key_id, sig_hex, data_text):
    """Верифицировать подпись на машине стенда (ctypes + openssl). Returns bool."""
    rc, out, err = ssh_run(
        f"cd {shlex.quote(WT_TOOL_DIR)} && python3 - "
        f"{wallet['slot']} {shlex.quote(WT_PIN)} "
        f"{key_id.encode().hex()} {sig_hex} {shlex.quote(data_text)}",
        stdin_text=VERIFY_PY,
    )
    if rc != 0:
        return False
    return "E2E-VERIFY: OK" in out
