import hmac
import struct
import time
from itertools import product

from cryptography.hazmat.primitives.asymmetric import mlkem
from pydantic import BaseModel, ConfigDict, Field, StrictInt, ValidationError

from async_imessage.enums import TetraVersion
from async_imessage.errors import EncryptionError, UnsupportedDeviceError
from async_imessage.models import BASE64_JSON, IMessageModel, StateModel, TetraKey, TetraPrekeyBundle
from async_imessage.registration.identity import NGMIdentity
from async_imessage.tetra import primitives
from async_imessage.tetra.constants import (
    TETRA,
    OuterMessageField,
    PlaintextField,
    PrekeyExtensionField,
    PrekeyField,
    PublicDeviceIdentityField,
    TetraMessageField,
)
from async_imessage.tetra.protobuf import encode_field, parse_fields, parse_message


class TetraMessage(IMessageModel):
    """One encrypted message for one device."""

    message_version: TetraVersion
    ciphertext: bytes
    signature: bytes = b""
    ecdh_public_key: TetraKey
    kem_public_key: bytes = b""
    kem_encapsulation: bytes = b""
    message_index: StrictInt = Field(ge=0, le=TETRA.maximum_message_index)
    used_prekey_hash: bytes = b""
    message_key_indicator: bytes

    def to_bytes(self) -> bytes:
        """The message as it goes on the wire, in the field order Apple uses."""
        numbers = TetraMessageField
        fields = (
            (numbers.MESSAGE_VERSION, self.message_version),
            (numbers.ECDH_PUBLIC_KEY, self.ecdh_public_key),
            (numbers.CIPHERTEXT, self.ciphertext),
            (numbers.SIGNATURE, self.signature),
            (numbers.KEM_PUBLIC_KEY, self.kem_public_key),
            (numbers.KEM_ENCAPSULATION, self.kem_encapsulation),
            (numbers.MESSAGE_INDEX, self.message_index),
            (numbers.USED_PREKEY_HASH, self.used_prekey_hash),
            (numbers.MESSAGE_KEY_INDICATOR, self.message_key_indicator),
        )
        # An absent key is left out, and a zero index is not.
        message = b"".join(encode_field(number, value=value) for number, value in fields if value != b"")
        return encode_field(OuterMessageField.MESSAGE, value=message)

    def build_signed_data(self, authenticated_data: bytes) -> bytes:
        return b"".join(
            (
                TETRA.signature_domain,
                struct.pack(">I", self.message_version),
                primitives.encode_length_prefixed(self.ciphertext),
                primitives.encode_length_prefixed(authenticated_data),
                self.message_key_indicator,
                self.ecdh_public_key,
                struct.pack("<I", self.message_index),
                primitives.encode_length_prefixed(self.kem_public_key),
                primitives.encode_length_prefixed(self.kem_encapsulation),
                struct.pack(">H", len(self.used_prekey_hash)),
                self.used_prekey_hash,
            )
        )


def parse_tetra_message(data: bytes) -> TetraMessage:
    """Read a message in any of the three forms devices send: inside an outer message, on its own, or beside the
    sender's keys."""
    match parse_fields(data):
        case {OuterMessageField.KEYS: bytes(), OuterMessageField.FIRST_MESSAGE: bytes() as message}:
            pass
        case {TetraMessageField.MESSAGE_VERSION: int()}:
            message = data
        case {OuterMessageField.MESSAGE: bytes() as message}:
            pass
        case _:
            raise EncryptionError("the payload holds no Tetra message")
    return parse_message(message, field_numbers=TetraMessageField, model_class=TetraMessage)


class ConversationParty(IMessageModel):
    """One device in a conversation. The keys of a session are bound to both."""

    handle: str
    push_token: bytes
    device_public_key: bytes

    def to_bytes(self) -> bytes:
        return (
            primitives.encode_length_prefixed(self.handle.encode())
            + primitives.encode_length_prefixed(self.push_token)
            + self.device_public_key
        )


class Prekeys(IMessageModel):
    """The keys a device publishes, before we checked its signatures."""

    ecdh_prekey: TetraKey
    ecdh_signature: bytes
    prekey_timestamp: bytes
    extension: bytes


class PrekeyExtension(IMessageModel):
    kem_prekey: bytes
    registration_signature: bytes


def read_device_public_key(identity: bytes) -> bytes:
    """A device's public key. Apple sends it bare, in a message, or in a message inside another one."""
    while len(identity) != TETRA.key_bytes:
        match parse_fields(identity):
            case {PublicDeviceIdentityField.DEVICE_PUBLIC_KEY: bytes() as inner}:
                identity = inner
            case _:
                raise UnsupportedDeviceError("a device published no public key")
    return identity


def find_prekey_bundle(prekey_data: bytes, *, device_identity: bytes) -> TetraPrekeyBundle | None:
    """The PQ3 keys a device publishes, with both signatures checked, or `None` when it publishes none."""
    if PrekeyField.EXTENSION not in parse_fields(prekey_data):
        return None
    try:
        prekeys = parse_message(prekey_data, field_numbers=PrekeyField, model_class=Prekeys)
        extension = parse_message(prekeys.extension, field_numbers=PrekeyExtensionField, model_class=PrekeyExtension)
    except ValidationError as error:
        raise UnsupportedDeviceError(f"a device published keys we cannot read: {error}") from error
    device_public_key = read_device_public_key(device_identity)
    ecdh_data = primitives.build_ecdh_prekey_signature_data(prekeys.ecdh_prekey, timestamp=prekeys.prekey_timestamp)
    is_signed = primitives.verify_signature(
        ecdh_data, public_key=device_public_key, signature=prekeys.ecdh_signature
    ) and any(
        primitives.verify_signature(
            primitives.build_registration_signature_data(
                kem_prekey=extension.kem_prekey,
                ecdh_prekey=prekeys.ecdh_prekey,
                timestamp=prekeys.prekey_timestamp,
                version=version,
            ),
            public_key=device_public_key,
            signature=extension.registration_signature,
        )
        for version in TetraVersion
    )
    if not is_signed:
        raise UnsupportedDeviceError("a device published PQ3 keys without a signature we can check")
    return TetraPrekeyBundle(
        device_public_key=device_public_key,
        ecdh_prekey=prekeys.ecdh_prekey,
        kem_prekey=extension.kem_prekey,
        prekey_hash=primitives.compute_prekey_hash(
            prekey=prekeys.ecdh_prekey,
            kem_prekey=extension.kem_prekey,
            registration_signature=extension.registration_signature,
        ),
    )


class MessageChain(StateModel):
    """The keys of the messages that go one way, one key per message."""

    head_key: TetraKey = Field(repr=False)
    head_index: int = 0
    skipped_keys: dict[int, TetraKey] = Field(default_factory=dict, repr=False)

    def take_message_key(self, index: int) -> tuple[MessageChain, bytes]:
        """The key of one message, and the chain without it. The keys we pass on the way stay for messages that arrive
        late, the newest of them when there are too many."""
        if index - self.head_index > TETRA.maximum_skipped_keys:
            raise EncryptionError(f"more than {TETRA.maximum_skipped_keys} messages are missing before this one")
        head_key = self.head_key
        keys = dict(self.skipped_keys)
        for passed in range(self.head_index, index + 1):
            keys[passed] = primitives.derive_message_key(head_key)
            head_key = primitives.derive_next_chain_key(head_key)
        if (message_key := keys.pop(index, None)) is None:
            raise EncryptionError("the key of this message was already used")
        for oldest in list(keys)[: -TETRA.maximum_skipped_keys]:
            del keys[oldest]
        head_index = max(self.head_index, index + 1)
        return MessageChain(head_key=head_key, head_index=head_index, skipped_keys=keys), message_key

    def take_key_of(self, message: TetraMessage) -> tuple[MessageChain, bytes]:
        """The same for a message we received, once its hint shows that the key fits."""
        chain, message_key = self.take_message_key(message.message_index)
        if not hmac.compare_digest(message.message_key_indicator, primitives.derive_message_key_indicator(message_key)):
            raise EncryptionError("no key of ours fits the message")
        return chain, message_key


class RatchetPair(StateModel):
    """A root key and the private key of ours that the other device's next keys build on."""

    root_key: TetraKey = Field(repr=False)
    private_key: TetraKey = Field(repr=False)


class ReceivingChain(StateModel):
    """The other device's key, and the chain of the messages it sent under it."""

    public_key: TetraKey
    chain: MessageChain


class SessionModel(BaseModel):
    """Base for what sealing and opening a message change. Save it after each."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True, **BASE64_JSON)


class TetraSession(SessionModel):
    """One PQ3 session with another device."""

    # The prekeys we started the session from. Empty when the other device started it.
    prekey_hash: bytes = b""
    send_conversation: bytes
    receive_conversation: bytes
    other_device_public_key: TetraKey
    other_ecdh_public_key: TetraKey
    other_kem_public_key: bytes = b""
    current_pair: RatchetPair
    previous_pair: RatchetPair | None = None
    kem_seed: bytes = Field(default_factory=primitives.generate_kem_seed, repr=False)
    previous_kem_seed: bytes | None = Field(default=None, repr=False)
    kem_encapsulation: bytes = b""
    send_chain: MessageChain | None = None
    send_index: int = 0
    receive_chain: MessageChain | None = None
    previous_receiving: ReceivingChain | None = None
    rekeyed_at: float = Field(default_factory=time.time)

    def seal_message(self, plaintext: bytes, *, device_private_key: bytes, authenticated_data: bytes) -> TetraMessage:
        """Encrypt and sign a message for the other device."""
        if self.send_chain is None:
            self.send_chain = self.ratchet_as_sender()
        # Only the message that starts a session names the prekeys it was started from.
        is_first_message = self.send_index == 0 and self.receive_chain is None
        self.send_chain, message_key = self.send_chain.take_message_key(self.send_index)
        inner = primitives.pad_message(encode_field(PlaintextField.PAYLOAD, value=plaintext))
        message = TetraMessage(
            message_version=TETRA.message_version,
            ciphertext=primitives.apply_message_cipher(inner, message_key=message_key),
            ecdh_public_key=primitives.derive_public_key(self.current_pair.private_key),
            kem_public_key=primitives.derive_kem_public_key(self.kem_seed),
            kem_encapsulation=self.kem_encapsulation,
            message_index=self.send_index,
            used_prekey_hash=self.prekey_hash if is_first_message else b"",
            message_key_indicator=primitives.derive_message_key_indicator(message_key),
        )
        self.send_index += 1
        signature = primitives.sign(message.build_signed_data(authenticated_data), private_key=device_private_key)
        return message.model_copy(update={"signature": signature})

    def open_message(self, message: TetraMessage, *, accepted_authenticated_data: tuple[bytes, ...]) -> bytes:
        """Check a message's signature and decrypt it. Each message opens once, and one that does not open leaves the
        session as it was."""
        if not any(
            primitives.verify_signature(
                message.build_signed_data(authenticated_data),
                public_key=self.other_device_public_key,
                signature=message.signature,
            )
            for authenticated_data in accepted_authenticated_data
        ):
            raise EncryptionError("the message is not signed by the device it names")
        previous = self.previous_receiving
        if previous is not None and previous.public_key == message.ecdh_public_key:
            chain, message_key = previous.chain.take_key_of(message)
            self.previous_receiving = ReceivingChain(public_key=previous.public_key, chain=chain)
        elif message.ecdh_public_key != self.other_ecdh_public_key:
            message_key = self.ratchet_as_receiver(message)
        elif self.receive_chain is not None:
            self.receive_chain, message_key = self.receive_chain.take_key_of(message)
            self.other_kem_public_key = message.kem_public_key or self.other_kem_public_key
        else:
            raise EncryptionError("the other device answered without a key of its own")
        match parse_fields(primitives.apply_message_cipher(message.ciphertext, message_key=message_key)):
            case {PlaintextField.PAYLOAD: bytes() as payload}:
                return payload
            case _:
                raise EncryptionError("the message has no payload")

    def ratchet_as_sender(self) -> MessageChain:
        """Make fresh keys for what we send next. Apple also changes the KEM key after 100 messages or a week."""
        now = time.time()
        if self.send_index >= TETRA.rekey_after_messages or now - self.rekeyed_at > TETRA.rekey_after_seconds:
            # The other device may still answer to the old one.
            self.previous_kem_seed = self.kem_seed
            self.kem_seed = primitives.generate_kem_seed()
        kem = primitives.KEMExchange()
        if self.other_kem_public_key:
            kem = primitives.encapsulate(mlkem.MLKEM768PublicKey.from_public_bytes(self.other_kem_public_key))
        private_key = primitives.generate_private_key()
        keys = primitives.derive_root_chain(
            self.current_pair.root_key,
            label=TETRA.ratchet_label,
            conversation=self.send_conversation,
            receiver_public_key=self.other_ecdh_public_key,
            sender_public_key=primitives.derive_public_key(private_key),
            shared_secret=primitives.derive_shared_secret(private_key, public_key=self.other_ecdh_public_key),
            kem=kem,
        )
        self.previous_pair = self.current_pair
        self.current_pair = RatchetPair(root_key=keys.root_key, private_key=private_key)
        self.kem_encapsulation = kem.encapsulation
        self.send_index = 0
        self.rekeyed_at = now
        return MessageChain(head_key=keys.chain_key)

    def ratchet_as_receiver(self, message: TetraMessage) -> bytes:
        """Follow the other device to its new keys, and return the key of its message. It may not have seen our latest
        keys yet, so we also try the ones before."""
        pairs = [self.current_pair, self.previous_pair]
        kem_seeds = [self.kem_seed, self.previous_kem_seed] if message.kem_encapsulation else [b""]
        for pair, kem_seed in product(pairs, kem_seeds):
            if pair is None or kem_seed is None:
                continue
            keys = self.derive_receiving_keys(message, pair=pair, kem_seed=kem_seed)
            try:
                chain, message_key = MessageChain(head_key=keys.chain_key).take_key_of(message)
            except EncryptionError:
                continue
            break
        else:
            raise EncryptionError("no keys of ours fit the message")
        if pair is self.current_pair:
            self.previous_pair = None
            if message.kem_encapsulation:
                self.previous_kem_seed = None
        if self.receive_chain is not None:
            self.previous_receiving = ReceivingChain(public_key=self.other_ecdh_public_key, chain=self.receive_chain)
        self.current_pair = RatchetPair(root_key=keys.root_key, private_key=self.current_pair.private_key)
        self.receive_chain = chain
        self.other_ecdh_public_key = message.ecdh_public_key
        self.other_kem_public_key = message.kem_public_key or self.other_kem_public_key
        # Our next message needs new keys too.
        self.send_chain = None
        return message_key

    def derive_receiving_keys(
        self, message: TetraMessage, *, pair: RatchetPair, kem_seed: bytes
    ) -> primitives.RootChainKeys:
        kem = primitives.KEMExchange()
        if kem_seed:
            private_key = mlkem.MLKEM768PrivateKey.from_seed_bytes(kem_seed)
            kem = primitives.decapsulate(private_key, encapsulation=message.kem_encapsulation)
        return primitives.derive_root_chain(
            pair.root_key,
            label=TETRA.ratchet_label,
            conversation=self.receive_conversation,
            receiver_public_key=primitives.derive_public_key(pair.private_key),
            sender_public_key=message.ecdh_public_key,
            shared_secret=primitives.derive_shared_secret(pair.private_key, public_key=message.ecdh_public_key),
            kem=kem,
        )


def start_session(bundle: TetraPrekeyBundle, *, us: ConversationParty, them: ConversationParty) -> TetraSession:
    """Start a session with a device from the keys it publishes."""
    private_key = primitives.generate_private_key()
    kem = primitives.encapsulate(mlkem.MLKEM1024PublicKey.from_public_bytes(bundle.kem_prekey))
    send_conversation = us.to_bytes() + them.to_bytes()
    keys = primitives.derive_root_chain(
        TETRA.starting_root_key,
        label=TETRA.start_label,
        conversation=send_conversation,
        receiver_public_key=bundle.ecdh_prekey,
        sender_public_key=primitives.derive_public_key(private_key),
        shared_secret=primitives.derive_shared_secret(private_key, public_key=bundle.ecdh_prekey),
        kem=kem,
    )
    return TetraSession(
        prekey_hash=bundle.prekey_hash,
        send_conversation=send_conversation,
        receive_conversation=them.to_bytes() + us.to_bytes(),
        other_device_public_key=bundle.device_public_key,
        other_ecdh_public_key=bundle.ecdh_prekey,
        current_pair=RatchetPair(root_key=keys.root_key, private_key=private_key),
        kem_encapsulation=kem.encapsulation,
        send_chain=MessageChain(head_key=keys.chain_key),
    )


def accept_session(
    message: TetraMessage, *, identity: NGMIdentity, us: ConversationParty, them: ConversationParty
) -> TetraSession:
    """Join the session another device started with this message, from the keys we published."""
    receive_conversation = them.to_bytes() + us.to_bytes()
    keys = primitives.derive_root_chain(
        TETRA.starting_root_key,
        label=TETRA.start_label,
        conversation=receive_conversation,
        receiver_public_key=primitives.derive_public_key(identity.prekey_private_key),
        sender_public_key=message.ecdh_public_key,
        shared_secret=primitives.derive_shared_secret(identity.prekey_private_key, public_key=message.ecdh_public_key),
        kem=primitives.decapsulate(
            mlkem.MLKEM1024PrivateKey.from_seed_bytes(identity.kem_seed), encapsulation=message.kem_encapsulation
        ),
    )
    return TetraSession(
        send_conversation=us.to_bytes() + them.to_bytes(),
        receive_conversation=receive_conversation,
        other_device_public_key=them.device_public_key,
        other_ecdh_public_key=message.ecdh_public_key,
        other_kem_public_key=message.kem_public_key,
        current_pair=RatchetPair(root_key=keys.root_key, private_key=identity.prekey_private_key),
        receive_chain=MessageChain(head_key=keys.chain_key),
    )


class TetraSessions(SessionModel):
    """The sessions with one device: the one we write in, and the last few before it, for messages still on their
    way."""

    current: TetraSession
    retired: tuple[TetraSession, ...] = ()
    # The key of each message that started a session. A second session from the same message would undo the first.
    opening_keys: tuple[TetraKey, ...] = ()

    def replace_current(self, session: TetraSession) -> None:
        self.retired = (self.current, *self.retired)[: TETRA.maximum_retired_sessions]
        self.current = session

    def open_message(self, message: TetraMessage, *, accepted_authenticated_data: tuple[bytes, ...]) -> bytes:
        """Open a message with the session it belongs to, and write in that one from now on."""
        sessions = (self.current, *self.retired)
        reasons: list[str] = []
        for session in sessions:
            try:
                plaintext = session.open_message(message, accepted_authenticated_data=accepted_authenticated_data)
            except EncryptionError as error:
                reasons.append(str(error))
                continue
            self.current = session
            self.retired = tuple(other for other in sessions if other is not session)
            return plaintext
        raise EncryptionError(f"no session with this device opens the message: {'; '.join(reasons)}")
