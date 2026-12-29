from cryptography.hazmat.primitives.asymmetric import mlkem
from pydantic import Field

from async_imessage.models import IMessageModel


class PrekeyData(IMessageModel):
    ecdh_prekey: bytes
    ecdh_signature: bytes
    prekey_timestamp: bytes
    extension: bytes | None = None


class PrekeyExtension(IMessageModel):
    kem_prekey: bytes
    registration_signature: bytes


class TetraMessage(IMessageModel):
    message_version: int
    ciphertext: bytes
    signature: bytes = b""
    ecdh_public_key: bytes
    kem_public_key: bytes = b""
    kem_encapsulation: bytes = b""
    message_index: int
    used_prekey_hash: bytes = b""
    message_key_indicator: bytes


class ConversationParty(IMessageModel):
    handle: str
    push_token: bytes
    device_public_key: bytes


class MessageChain(IMessageModel):
    head_key: bytes = Field(repr=False)
    head_index: int = 0


class RatchetPair(IMessageModel):
    root_key: bytes = Field(repr=False)
    private_key: bytes = Field(repr=False)


class TetraSession(IMessageModel):
    prekey_hash: bytes = b""
    send_conversation: bytes
    receive_conversation: bytes
    other_device_public_key: bytes
    other_ecdh_public_key: bytes
    other_kem_public_key: bytes = b""
    current_pair: RatchetPair
    kem_seed: bytes = Field(
        default_factory=lambda: mlkem.MLKEM768PrivateKey.generate().private_bytes_raw(),
        repr=False,
    )
    kem_encapsulation: bytes = b""
    send_chain: MessageChain | None = None
    send_index: int = 0
    receive_chain: MessageChain | None = None
