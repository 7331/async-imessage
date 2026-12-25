import hashlib
import hmac
import secrets
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mlkem
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from pydantic import Field

from async_imessage.errors import EncryptionError
from async_imessage.models import IMessageModel
from async_imessage.tetra.constants import TETRA, PlaintextField
from async_imessage.tetra.protobuf import encode_field


class RootChainKeys(IMessageModel):
    root_key: bytes = Field(repr=False)
    chain_key: bytes = Field(repr=False)


class KEMExchange(IMessageModel):
    """The half of a key exchange a quantum computer cannot undo. All empty while the other device has not sent us its
    KEM key."""

    receiver_public_key: bytes = b""
    encapsulation: bytes = b""
    shared_secret: bytes = Field(default=b"", repr=False)


def expand_key(key: bytes, *, info: bytes, length: int) -> bytes:
    return HKDFExpand(algorithm=hashes.SHA384(), length=length, info=info).derive(key)


def load_private_key(private_key: bytes) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(int.from_bytes(private_key, "big"), TETRA.curve)


def load_public_key(public_key: bytes) -> ec.EllipticCurvePublicKey:
    """Apple writes a key as its X alone, and means the point with the smaller Y."""
    try:
        even = ec.EllipticCurvePublicKey.from_encoded_point(TETRA.curve, b"\x02" + public_key).public_numbers()
    except ValueError as error:
        raise EncryptionError(f"a public key is not on the curve: {error}") from error
    return ec.EllipticCurvePublicNumbers(even.x, min(even.y, TETRA.field_prime - even.y), TETRA.curve).public_key()


def generate_private_key() -> bytes:
    """A key whose public point is the one with the smaller Y, as Apple wants it."""
    numbers = ec.generate_private_key(TETRA.curve).private_numbers()
    scalar = numbers.private_value
    if numbers.public_numbers.y > TETRA.field_prime - numbers.public_numbers.y:
        scalar = TETRA.curve_order - scalar
    return scalar.to_bytes(TETRA.key_bytes, "big")


def derive_public_key(private_key: bytes) -> bytes:
    return load_private_key(private_key).public_key().public_numbers().x.to_bytes(TETRA.key_bytes, "big")


def derive_shared_secret(private_key: bytes, *, public_key: bytes) -> bytes:
    return load_private_key(private_key).exchange(ec.ECDH(), load_public_key(public_key))


def generate_kem_seed() -> bytes:
    return mlkem.MLKEM768PrivateKey.generate().private_bytes_raw()


def derive_kem_public_key(seed: bytes) -> bytes:
    return mlkem.MLKEM768PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()


def encapsulate(public_key: mlkem.MLKEM768PublicKey | mlkem.MLKEM1024PublicKey) -> KEMExchange:
    shared_secret, encapsulation = public_key.encapsulate()
    return KEMExchange(
        receiver_public_key=public_key.public_bytes_raw(), encapsulation=encapsulation, shared_secret=shared_secret
    )


def decapsulate(
    private_key: mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey, *, encapsulation: bytes
) -> KEMExchange:
    """A message that starts a session is made for our bigger key, and later ones for the smaller, so the sizes tell
    them apart."""
    try:
        shared_secret = private_key.decapsulate(encapsulation)
    except ValueError as error:
        raise EncryptionError(f"the message was made for another kind of key: {error}") from error
    return KEMExchange(
        receiver_public_key=private_key.public_key().public_bytes_raw(),
        encapsulation=encapsulation,
        shared_secret=shared_secret,
    )


def sign(data: bytes, *, private_key: bytes) -> bytes:
    """Signing the same data twice gives the same signature."""
    signature = load_private_key(private_key).sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    return b"".join(number.to_bytes(TETRA.key_bytes, "big") for number in decode_dss_signature(signature))


def verify_signature(data: bytes, *, public_key: bytes, signature: bytes) -> bool:
    if len(signature) != TETRA.signature_bytes:
        return False
    first = int.from_bytes(signature[: TETRA.key_bytes], "big")
    second = int.from_bytes(signature[TETRA.key_bytes :], "big")
    try:
        load_public_key(public_key).verify(encode_dss_signature(first, second), data, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def derive_root_chain(
    root_key: bytes,
    *,
    label: bytes,
    conversation: bytes,
    receiver_public_key: bytes,
    sender_public_key: bytes,
    shared_secret: bytes,
    kem: KEMExchange,
) -> RootChainKeys:
    """The next root key and message chain, from both key exchanges and everything that names the conversation."""
    context = b"".join(
        (
            TETRA.root_domain,
            conversation,
            label,
            receiver_public_key,
            sender_public_key,
            encode_length_prefixed(kem.encapsulation),
            encode_length_prefixed(kem.receiver_public_key),
        )
    )
    mixed = hmac.digest(root_key, shared_secret, TETRA.hash_algorithm)
    keys = expand_key(
        hmac.digest(kem.shared_secret, mixed, TETRA.hash_algorithm), info=context, length=TETRA.key_bytes * 2
    )
    return RootChainKeys(root_key=keys[: TETRA.key_bytes], chain_key=keys[TETRA.key_bytes :])


def encode_length_prefixed(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def build_ecdh_prekey_signature_data(ecdh_prekey: bytes, *, timestamp: bytes) -> bytes:
    return TETRA.prekey_signature_domain + ecdh_prekey + timestamp


def build_registration_signature_data(
    *, kem_prekey: bytes, ecdh_prekey: bytes, timestamp: bytes, version: int
) -> bytes:
    return TETRA.registration_domain + kem_prekey + ecdh_prekey + timestamp + struct.pack("<I", version)


def compute_prekey_hash(*, prekey: bytes, kem_prekey: bytes, registration_signature: bytes) -> bytes:
    """The short name Apple gives a device's prekeys."""
    point = load_public_key(prekey).public_numbers()
    raw_point = point.x.to_bytes(TETRA.key_bytes, "big") + point.y.to_bytes(TETRA.key_bytes, "big")
    return hashlib.sha384(raw_point + kem_prekey + registration_signature).digest()[: TETRA.prekey_hash_bytes]


def derive_message_key(chain_key: bytes) -> bytes:
    return expand_key(chain_key, info=TETRA.symmetric_ratchet_domain + TETRA.message_key_label, length=TETRA.key_bytes)


def derive_next_chain_key(chain_key: bytes) -> bytes:
    return expand_key(chain_key, info=TETRA.symmetric_ratchet_domain + TETRA.chain_key_label, length=TETRA.key_bytes)


def derive_message_key_indicator(message_key: bytes) -> bytes:
    """A public hint that lets the receiver check it has the right key."""
    return expand_key(message_key, info=TETRA.indicator_domain, length=TETRA.indicator_bytes)


def apply_message_cipher(data: bytes, *, message_key: bytes) -> bytes:
    """Encrypt or decrypt: with this cipher both are the same step."""
    derived = expand_key(message_key, info=TETRA.keying_domain, length=TETRA.initial_value_bytes + TETRA.key_bytes)
    initial_value, key = derived[: TETRA.initial_value_bytes], derived[TETRA.initial_value_bytes :]
    return Cipher(algorithms.AES256(key), modes.CTR(initial_value)).encryptor().update(data)


def pad_message(message: bytes) -> bytes:
    """Fill the message up to a multiple of 16 with a field of random bytes that readers skip."""
    if not (missing := -len(message) % TETRA.padding_alignment):
        return message
    if missing < TETRA.minimum_padding:
        missing += TETRA.padding_alignment
    padding = secrets.token_bytes(missing - TETRA.minimum_padding)
    return message + encode_field(PlaintextField.PADDING, value=padding)
