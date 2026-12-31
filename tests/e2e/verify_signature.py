"""Автономная проверка на стенде. Файл передаётся по SSH в python3 через stdin."""

from contextlib import ExitStack
import ctypes
from pathlib import Path
import subprocess
import sys
import tempfile


def token_point(slot, pin, key_id):
    """Получить CKA_EC_POINT единственного открытого ключа с данным CKA_ID."""
    lib = ctypes.CDLL("./libwtpkcs11ecp.so")
    ulong = ctypes.c_ulong
    cka_class, cka_id, cka_ec_point = 0, 0x102, 0x181

    class Attribute(ctypes.Structure):
        _fields_ = [("type", ulong), ("pValue", ctypes.c_void_p), ("ulValueLen", ulong)]

    def call(name, *args):
        func = getattr(lib, name)
        func.restype = ulong
        rv = func(*args)
        if rv:
            raise RuntimeError(f"{name}: 0x{rv:08X}")

    session = ulong()
    with ExitStack() as cleanup:
        call("C_Initialize", None)
        cleanup.callback(call, "C_Finalize", None)
        call("C_OpenSession", ulong(slot), ulong(6), None, None, ctypes.byref(session))
        cleanup.callback(call, "C_CloseSession", session)
        call("C_Login", session, ulong(1), pin, ulong(len(pin)))
        cleanup.callback(call, "C_Logout", session)

        public = ulong(2)
        identifier = ctypes.create_string_buffer(key_id)
        template = (Attribute * 2)(
            Attribute(cka_class, ctypes.addressof(public), ctypes.sizeof(public)),
            Attribute(cka_id, ctypes.addressof(identifier), len(key_id)),
        )
        call("C_FindObjectsInit", session, template, ulong(2))
        try:
            objects = (ulong * 2)()
            count = ulong()
            call("C_FindObjects", session, objects, ulong(2), ctypes.byref(count))
            if count.value != 1:
                raise ValueError("Ожидался один открытый ключ")
        finally:
            call("C_FindObjectsFinal", session)

        attr = Attribute(cka_ec_point, None, 0)
        handle = ulong(objects[0])
        call("C_GetAttributeValue", session, handle, ctypes.byref(attr), ulong(1))
        if attr.ulValueLen not in (33, 35, 65, 67):
            raise ValueError("Неожиданный размер CKA_EC_POINT")
        buf = ctypes.create_string_buffer(attr.ulValueLen)
        attr.pValue = ctypes.addressof(buf)
        call("C_GetAttributeValue", session, handle, ctypes.byref(attr), ulong(1))
        if attr.ulValueLen != len(buf):
            raise ValueError("Размер CKA_EC_POINT изменился")
        return buf.raw


def tlv(tag, body):
    # Все элементы DER ниже короче 128 байт.
    return bytes([tag, len(body)]) + body


def public_key_der(point):
    # PKCS#11 OCTET STRING или голая точка SEC1. OpenSSL сам читает обе формы точки.
    if len(point) in (35, 67) and point[:2] == bytes([4, len(point) - 2]):
        point = point[2:]
    if not ((len(point) == 33 and point[0] in (2, 3)) or
            (len(point) == 65 and point[0] == 4)):
        raise ValueError("Некорректная точка secp256k1")
    ec_public_key = bytes.fromhex("06072a8648ce3d0201")
    secp256k1 = bytes.fromhex("06052b8104000a")
    algorithm = tlv(0x30, ec_public_key + secp256k1)
    return tlv(0x30, algorithm + tlv(0x03, b"\x00" + point))


def signature_der(raw):
    def integer(value):
        value = value.lstrip(b"\x00")
        if not value or value[0] & 0x80:
            value = b"\x00" + value
        return tlv(0x02, value)

    if len(raw) != 64:
        raise ValueError("Ожидалась подпись длиной 64 байта")
    return tlv(0x30, integer(raw[:32]) + integer(raw[32:]))


def verify(point, signature, data):
    with tempfile.TemporaryDirectory() as directory:
        public_key = Path(directory) / "key.der"
        sig = Path(directory) / "signature.der"
        public_key.write_bytes(public_key_der(point))
        sig.write_bytes(signature_der(signature))
        result = subprocess.run(
            ["openssl", "dgst", "-sha256", "-keyform", "DER", "-verify", str(public_key),
             "-signature", str(sig)],
            input=data, capture_output=True,
        )
        return result.returncode == 0


if __name__ == "__main__":
    slot, pin, key_id, sig_hex, text = sys.argv[1:]
    point = token_point(int(slot), pin.encode(), bytes.fromhex(key_id))
    if not verify(point, bytes.fromhex(sig_hex), text.encode()):
        raise SystemExit("E2E-VERIFY: FAIL")
    print("E2E-VERIFY: OK")
