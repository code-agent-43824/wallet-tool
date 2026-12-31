"""Общий мок объектов PKCS#11 для списка ключей и операций по номеру."""

import ctypes

import commands
import pkcs11
import pkcs11_structs as structs


def key(kind, key_id, key_type=structs.CKK_RSA):
    attrs = {"_class": kind, structs.CKA_KEY_TYPE: key_type}
    if key_id is not None:
        attrs[structs.CKA_ID] = key_id
    return attrs


class KeyObjects:
    """Объекты по хэндлу. None вместо CKA_ID означает отсутствие атрибута."""

    def __init__(self, objects, *, find_objects_init_rv=0):
        self.objects = objects
        self.find_objects_init_rv = find_objects_init_rv
        self.calls = []
        self.reads = []
        self.destroyed = []

    def install(self, monkeypatch):
        monkeypatch.setattr(pkcs11, "load_pkcs11_lib", lambda: self)
        monkeypatch.setattr(commands, "define_pkcs11_functions", lambda x: None)

    def C_Initialize(self, _):
        self.calls.append("C_Initialize")
        return 0

    def C_OpenSession(self, slot, flags, app, notify, session_ptr):
        self.calls.append("C_OpenSession")
        session_ptr._obj.value = 1
        return 0

    def C_Login(self, session, user, pin, length):
        self.calls.append("C_Login")
        return 0

    def C_Logout(self, session):
        self.calls.append("C_Logout")
        return 0

    def C_CloseSession(self, session):
        self.calls.append("C_CloseSession")
        return 0

    def C_Finalize(self, _):
        self.calls.append("C_Finalize")
        return 0

    def C_FindObjectsInit(self, session, template_ptr, count):
        attr = ctypes.cast(template_ptr, ctypes.POINTER(structs.CK_ATTRIBUTE)).contents
        assert count == 1 and attr.type == structs.CKA_CLASS
        kind = ctypes.c_ulong.from_address(attr.pValue).value
        self.pending = iter(h for h, obj in self.objects.items() if obj["_class"] == kind)
        return self.find_objects_init_rv

    def C_FindObjects(self, session, obj_ptr, max_obj, count_ptr):
        handle = next(self.pending, None)
        count_ptr._obj.value = int(handle is not None)
        if handle is not None:
            obj_ptr._obj.value = handle
        return 0

    def C_FindObjectsFinal(self, session):
        return 0

    def C_GetAttributeValue(self, session, obj, attr_ptr, count):
        assert count == 1
        attr = ctypes.cast(attr_ptr, ctypes.POINTER(structs.CK_ATTRIBUTE)).contents
        self.reads.append((obj.value, attr.type))
        value = self.objects[obj.value].get(attr.type)
        if value is None:
            return 0x12  # CKR_ATTRIBUTE_TYPE_INVALID
        if attr.type == structs.CKA_KEY_TYPE:
            value = bytes(ctypes.c_ulong(value))
        if attr.pValue:
            assert attr.ulValueLen >= len(value)
            ctypes.memmove(attr.pValue, value, len(value))
        attr.ulValueLen = len(value)
        return 0

    def C_DestroyObject(self, session, handle):
        self.destroyed.append(handle.value)
        del self.objects[handle.value]
        return 0


def run_list_keys(monkeypatch, mock, pin=None):
    mock.install(monkeypatch)
    return commands.run_command_list_keys(mock, wallet_id=1, pin=pin)
