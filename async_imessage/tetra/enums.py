from enum import IntEnum


class ProtobufWireType(IntEnum):
    VARINT = 0
    FIXED64 = 1
    BYTES = 2
    FIXED32 = 5


class TetraMessageField(IntEnum):
    MESSAGE_VERSION = 1
    CIPHERTEXT = 2
    SIGNATURE = 3
    ECDH_PUBLIC_KEY = 4
    KEM_PUBLIC_KEY = 5
    KEM_ENCAPSULATION = 6
    MESSAGE_INDEX = 7
    USED_PREKEY_HASH = 8
    MESSAGE_KEY_INDICATOR = 9


class OuterMessageField(IntEnum):
    KEYS = 1
    FIRST_MESSAGE = 2
    MESSAGE = 4


class PlaintextField(IntEnum):
    PAYLOAD = 1
    PADDING = 15


class PrekeyField(IntEnum):
    ECDH_PREKEY = 1
    ECDH_SIGNATURE = 2
    PREKEY_TIMESTAMP = 3
    EXTENSION = 4


class PrekeyExtensionField(IntEnum):
    KEM_PREKEY = 1
    REGISTRATION_SIGNATURE = 2


class PublicDeviceIdentityField(IntEnum):
    DEVICE_PUBLIC_KEY = 1
    TETRA_VERSION = 2


class KeyTransparencyField(IntEnum):
    DEVICE_IDENTITY = 1
    NGM_VERSION = 2
    KEY_TRANSPARENCY_VERSION = 3
