from enum import IntEnum

from cryptography.hazmat.primitives.asymmetric import ec
from pydantic import BaseModel, ConfigDict

from async_imessage.enums import TetraVersion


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
    """What goes round a Tetra message. A device either puts its own keys beside its first message, or none."""

    KEYS = 1
    FIRST_MESSAGE = 2
    MESSAGE = 4


class PlaintextField(IntEnum):
    """The inside of a message, once decrypted."""

    PAYLOAD = 1
    PADDING = 15


class PrekeyField(IntEnum):
    """The keys a device publishes, so others can start a session with it."""

    ECDH_PREKEY = 1
    ECDH_SIGNATURE = 2
    PREKEY_TIMESTAMP = 3
    EXTENSION = 4


class PrekeyExtensionField(IntEnum):
    """What a device adds to its keys when it speaks PQ3."""

    KEM_PREKEY = 1
    REGISTRATION_SIGNATURE = 2


class PublicDeviceIdentityField(IntEnum):
    DEVICE_PUBLIC_KEY = 1
    TETRA_VERSION = 2


class KeyTransparencyField(IntEnum):
    """What Apple writes about a device in its public log of keys."""

    DEVICE_IDENTITY = 1
    NGM_VERSION = 2
    KEY_TRANSPARENCY_VERSION = 3


class TetraProtocol(BaseModel, frozen=True):
    """PQ3, which Apple calls Tetra."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    message_version: TetraVersion = TetraVersion.IOS_18
    # The curve every Tetra key is on.
    curve: ec.EllipticCurve = ec.SECP256R1()
    field_prime: int = 0xFFFF_FFFF_0000_0001_0000_0000_0000_0000_0000_0000_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF
    curve_order: int = 0xFFFF_FFFF_0000_0000_FFFF_FFFF_FFFF_FFFF_BCE6_FAAD_A717_9E84_F3B9_CAC2_FC63_2551
    hash_algorithm: str = "sha384"
    root_domain: bytes = b"Tetra-v1.0-RootKeyDerivation-"
    start_label: bytes = b"TetraStart-"
    ratchet_label: bytes = b"TetraRatchet-"
    symmetric_ratchet_domain: bytes = b"Tetra-v1.0-SymmetricRatchet-"
    message_key_label: bytes = b"MessageKeyDerivation"
    chain_key_label: bytes = b"ChainKeyDerivation"
    keying_domain: bytes = b"Tetra-v1.0-SymmetricLayer-AES-CTR-Keying"
    indicator_domain: bytes = b"Tetra-v1.0-SymmetricLayer-MessageKeyIndicator"
    signature_domain: bytes = b"com.apple.Tetra.MessageSignature"
    registration_domain: bytes = b"com.apple.Tetra.Registration"
    prekey_signature_domain: bytes = b"NGMPrekeySignature"
    # Every session starts from an empty root key.
    starting_root_key: bytes = b"\x00" * 32
    key_bytes: int = 32
    initial_value_bytes: int = 16
    indicator_bytes: int = 16
    prekey_hash_bytes: int = 16
    signature_bytes: int = 64
    # The message index is a UInt32 on the wire.
    maximum_message_index: int = 0xFFFF_FFFF
    maximum_skipped_keys: int = 50_000
    maximum_retired_sessions: int = 2
    rekey_after_messages: int = 100
    rekey_after_seconds: int = 604_800
    padding_alignment: int = 16
    # The number and the length of the padding field take a byte each.
    minimum_padding: int = 2


class ProtobufFormat(BaseModel, frozen=True):
    wire_type_bits: int = 3
    wire_type_mask: int = 0x07
    fixed32_bytes: int = 4
    fixed64_bytes: int = 8


TETRA = TetraProtocol()
PROTOBUF = ProtobufFormat()
