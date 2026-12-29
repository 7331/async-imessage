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

from async_imessage.enums import TetraVersion
from async_imessage.models import IMessageModel, NGMIdentity, TetraPrekeyBundle
from async_imessage.tetra.enums import (
    OuterMessageField,
    PlaintextField,
    PrekeyExtensionField,
    PrekeyField,
    PublicDeviceIdentityField,
    TetraMessageField,
)
from async_imessage.tetra.models import (
    ConversationParty,
    MessageChain,
    PrekeyData,
    PrekeyExtension,
    RatchetPair,
    TetraMessage,
    TetraSession,
)
from async_imessage.tetra.protobuf import ProtobufCodec


class KEMExchange(IMessageModel):
    receiver_public_key: bytes = b""
    encapsulation: bytes = b""
    shared_secret: bytes = Field(b"", repr=False)


class TetraService:
    """Seals and opens PQ3 (Tetra) double-ratchet iMessage payloads."""

    CURVE = ec.SECP256R1()
    FIELD_PRIME = 0xFFFF_FFFF_0000_0001_0000_0000_0000_0000_0000_0000_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF
    CURVE_ORDER = 0xFFFF_FFFF_0000_0000_FFFF_FFFF_FFFF_FFFF_BCE6_FAAD_A717_9E84_F3B9_CAC2_FC63_2551

    def __init__(self) -> None:
        self.protobuf = ProtobufCodec()

    def public_key_bytes(self, private_key: bytes) -> bytes:
        return (
            ec.derive_private_key(int.from_bytes(private_key, "big"), self.CURVE)
            .public_key()
            .public_numbers()
            .x.to_bytes(32, "big")
        )

    def load_public_key(self, public_key: bytes) -> ec.EllipticCurvePublicKey:
        even = ec.EllipticCurvePublicKey.from_encoded_point(self.CURVE, b"\x02" + public_key).public_numbers()
        y = min(even.y, self.FIELD_PRIME - even.y)
        return ec.EllipticCurvePublicNumbers(even.x, y, self.CURVE).public_key()

    def generate_private_key(self) -> bytes:
        numbers = ec.generate_private_key(self.CURVE).private_numbers()
        scalar = numbers.private_value
        if numbers.public_numbers.y > self.FIELD_PRIME - numbers.public_numbers.y:
            scalar = self.CURVE_ORDER - scalar
        return scalar.to_bytes(32, "big")

    def sign(self, data: bytes, *, private_key: bytes) -> bytes:
        key = ec.derive_private_key(int.from_bytes(private_key, "big"), self.CURVE)
        signature = key.sign(data, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        return b"".join(number.to_bytes(32, "big") for number in decode_dss_signature(signature))

    def verify_signature(self, data: bytes, *, public_key: bytes, signature: bytes) -> bool:
        expected_signature_bytes = 64
        if len(signature) != expected_signature_bytes:
            return False
        first = int.from_bytes(signature[:32], "big")
        second = int.from_bytes(signature[32:], "big")
        try:
            self.load_public_key(public_key).verify(
                encode_dss_signature(first, second), data, ec.ECDSA(hashes.SHA256())
            )
        except InvalidSignature:
            return False
        return True

    def derive_root_chain(
        self,
        root_key: bytes,
        *,
        label: bytes,
        conversation: bytes,
        receiver_public_key: bytes,
        sender_public_key: bytes,
        shared_secret: bytes,
        kem: KEMExchange,
    ) -> tuple[bytes, bytes]:
        context = b"".join(
            (
                b"Tetra-v1.0-RootKeyDerivation-",
                conversation,
                label,
                receiver_public_key,
                sender_public_key,
                struct.pack(">I", len(kem.encapsulation)) + kem.encapsulation,
                struct.pack(">I", len(kem.receiver_public_key)) + kem.receiver_public_key,
            )
        )
        mixed = hmac.digest(root_key, shared_secret, "sha384")
        keys = HKDFExpand(algorithm=hashes.SHA384(), length=64, info=context).derive(
            hmac.digest(kem.shared_secret, mixed, "sha384")
        )
        return keys[:32], keys[32:]

    def apply_cipher(self, data: bytes, *, message_key: bytes) -> bytes:
        derived = HKDFExpand(
            algorithm=hashes.SHA384(), length=48, info=b"Tetra-v1.0-SymmetricLayer-AES-CTR-Keying"
        ).derive(message_key)
        return Cipher(algorithms.AES256(derived[16:]), modes.CTR(derived[:16])).encryptor().update(data)

    def pad_message(self, message: bytes, *, alignment: int = 16, minimum_padding: int = 2) -> bytes:
        if not (missing := -len(message) % alignment):
            return message
        if missing < minimum_padding:
            missing += alignment
        padding = secrets.token_bytes(missing - minimum_padding)
        return message + self.protobuf.encode_field(PlaintextField.PADDING, value=padding)

    def encode_message(self, message: TetraMessage) -> bytes:
        fields = (
            (TetraMessageField.MESSAGE_VERSION, message.message_version),
            (TetraMessageField.ECDH_PUBLIC_KEY, message.ecdh_public_key),
            (TetraMessageField.CIPHERTEXT, message.ciphertext),
            (TetraMessageField.SIGNATURE, message.signature),
            (TetraMessageField.KEM_PUBLIC_KEY, message.kem_public_key),
            (TetraMessageField.KEM_ENCAPSULATION, message.kem_encapsulation),
            (TetraMessageField.MESSAGE_INDEX, message.message_index),
            (TetraMessageField.USED_PREKEY_HASH, message.used_prekey_hash),
            (TetraMessageField.MESSAGE_KEY_INDICATOR, message.message_key_indicator),
        )
        inner = b"".join(self.protobuf.encode_field(number, value=value) for number, value in fields if value != b"")
        return self.protobuf.encode_field(OuterMessageField.MESSAGE, value=inner)

    def build_signed_data(self, message: TetraMessage, *, authenticated_data: bytes) -> bytes:
        return b"".join(
            (
                b"com.apple.Tetra.MessageSignature",
                struct.pack(">I", message.message_version),
                struct.pack(">I", len(message.ciphertext)) + message.ciphertext,
                struct.pack(">I", len(authenticated_data)) + authenticated_data,
                message.message_key_indicator,
                message.ecdh_public_key,
                struct.pack("<I", message.message_index),
                struct.pack(">I", len(message.kem_public_key)) + message.kem_public_key,
                struct.pack(">I", len(message.kem_encapsulation)) + message.kem_encapsulation,
                struct.pack(">H", len(message.used_prekey_hash)),
                message.used_prekey_hash,
            )
        )

    def encode_conversation(self, first: ConversationParty, *, second: ConversationParty) -> bytes:
        return b"".join(
            (
                struct.pack(">I", len(first.handle.encode())) + first.handle.encode(),
                struct.pack(">I", len(first.push_token)) + first.push_token,
                first.device_public_key,
                struct.pack(">I", len(second.handle.encode())) + second.handle.encode(),
                struct.pack(">I", len(second.push_token)) + second.push_token,
                second.device_public_key,
            )
        )

    def starts_new_session(self, message: TetraMessage, *, session: TetraSession) -> bool:
        # Session start uses ML-KEM-1024 (1568 B encapsulation) and sets used_prekey_hash on message 0;
        # ratchet steps use ML-KEM-768 (1088 B).
        initial_kem_bytes = 1568
        return bool(message.used_prekey_hash) or (
            len(message.kem_encapsulation) == initial_kem_bytes
            and message.ecdh_public_key != session.other_ecdh_public_key
        )

    def parse_message(self, data: bytes) -> TetraMessage:
        match self.protobuf.parse_fields(data):
            case {OuterMessageField.KEYS: bytes(), OuterMessageField.FIRST_MESSAGE: bytes() as message}:
                pass
            case {TetraMessageField.MESSAGE_VERSION: int()}:
                message = data
            case {OuterMessageField.MESSAGE: bytes() as message}:
                pass
            case _:
                raise ValueError("payload holds no Tetra message")
        return self.protobuf.parse_message(message, field_numbers=TetraMessageField, model_class=TetraMessage)

    def parse_prekey_bundle(self, prekey_data: bytes, *, device_identity: bytes) -> TetraPrekeyBundle | None:
        prekey = self.protobuf.parse_message(prekey_data, field_numbers=PrekeyField, model_class=PrekeyData)
        if prekey.extension is None:
            return None
        extension = self.protobuf.parse_message(
            prekey.extension, field_numbers=PrekeyExtensionField, model_class=PrekeyExtension
        )
        device_public_key = device_identity
        key_bytes = 32
        while len(device_public_key) != key_bytes:
            match self.protobuf.parse_fields(device_public_key):
                case {PublicDeviceIdentityField.DEVICE_PUBLIC_KEY: bytes() as inner}:
                    device_public_key = inner
                case _:
                    raise ValueError("device published no public key")
        is_signed = self.verify_signature(
            b"NGMPrekeySignature" + prekey.ecdh_prekey + prekey.prekey_timestamp,
            public_key=device_public_key,
            signature=prekey.ecdh_signature,
        ) and any(
            self.verify_signature(
                b"com.apple.Tetra.Registration"
                + extension.kem_prekey
                + prekey.ecdh_prekey
                + prekey.prekey_timestamp
                + struct.pack("<I", version),
                public_key=device_public_key,
                signature=extension.registration_signature,
            )
            for version in TetraVersion
        )
        if not is_signed:
            raise ValueError("device published PQ3 keys with an invalid signature")
        point = self.load_public_key(prekey.ecdh_prekey).public_numbers()
        prekey_hash = hashlib.sha384(
            point.x.to_bytes(32, "big")
            + point.y.to_bytes(32, "big")
            + extension.kem_prekey
            + extension.registration_signature
        ).digest()[:16]
        return TetraPrekeyBundle(
            device_public_key=device_public_key,
            ecdh_prekey=prekey.ecdh_prekey,
            kem_prekey=extension.kem_prekey,
            prekey_hash=prekey_hash,
        )

    def take_message_key(self, chain: MessageChain, *, index: int) -> tuple[MessageChain, bytes]:
        if index < chain.head_index:
            raise ValueError("message key was already used")
        head_key = chain.head_key
        message_key = b""
        for _ in range(chain.head_index, index + 1):
            message_key = HKDFExpand(
                algorithm=hashes.SHA384(), length=32, info=b"Tetra-v1.0-SymmetricRatchet-MessageKeyDerivation"
            ).derive(head_key)
            head_key = HKDFExpand(
                algorithm=hashes.SHA384(), length=32, info=b"Tetra-v1.0-SymmetricRatchet-ChainKeyDerivation"
            ).derive(head_key)
        return MessageChain(head_key=head_key, head_index=index + 1), message_key

    def seal_message(
        self, session: TetraSession, *, plaintext: bytes, device_private_key: bytes, authenticated_data: bytes
    ) -> TetraMessage:
        if session.send_chain is None:
            session.send_chain = self.ratchet_as_sender(session)
        is_first_message = session.send_index == 0 and session.receive_chain is None
        session.send_chain, message_key = self.take_message_key(session.send_chain, index=session.send_index)
        inner = self.pad_message(self.protobuf.encode_field(PlaintextField.PAYLOAD, value=plaintext))
        ecdh_public_key = self.public_key_bytes(session.current_pair.private_key)
        kem_public_key = mlkem.MLKEM768PrivateKey.from_seed_bytes(session.kem_seed).public_key().public_bytes_raw()
        indicator = HKDFExpand(
            algorithm=hashes.SHA384(), length=16, info=b"Tetra-v1.0-SymmetricLayer-MessageKeyIndicator"
        ).derive(message_key)
        message = TetraMessage(
            message_version=TetraVersion.IOS_18,
            ciphertext=self.apply_cipher(inner, message_key=message_key),
            ecdh_public_key=ecdh_public_key,
            kem_public_key=kem_public_key,
            kem_encapsulation=session.kem_encapsulation,
            message_index=session.send_index,
            used_prekey_hash=session.prekey_hash if is_first_message else b"",
            message_key_indicator=indicator,
        )
        session.send_index += 1
        message.signature = self.sign(
            self.build_signed_data(message, authenticated_data=authenticated_data),
            private_key=device_private_key,
        )
        return message

    def open_message(
        self, session: TetraSession, *, message: TetraMessage, accepted_authenticated_data: tuple[bytes, ...]
    ) -> bytes:
        if not any(
            self.verify_signature(
                self.build_signed_data(message, authenticated_data=authenticated_data),
                public_key=session.other_device_public_key,
                signature=message.signature,
            )
            for authenticated_data in accepted_authenticated_data
        ):
            raise ValueError("message signature does not match sender device")
        if message.ecdh_public_key != session.other_ecdh_public_key:
            message_key = self.ratchet_as_receiver(session, message=message)
        elif session.receive_chain is not None:
            session.receive_chain, message_key = self.take_message_key(
                session.receive_chain, index=message.message_index
            )
            session.other_kem_public_key = message.kem_public_key or session.other_kem_public_key
        else:
            raise ValueError("peer replied without ratcheting its ECDH key")
        expected_indicator = HKDFExpand(
            algorithm=hashes.SHA384(), length=16, info=b"Tetra-v1.0-SymmetricLayer-MessageKeyIndicator"
        ).derive(message_key)
        if not hmac.compare_digest(message.message_key_indicator, expected_indicator):
            raise ValueError("message key indicator does not match")
        match self.protobuf.parse_fields(self.apply_cipher(message.ciphertext, message_key=message_key)):
            case {PlaintextField.PAYLOAD: bytes() as payload}:
                return payload
            case _:
                raise ValueError("decrypted Tetra message has no payload")

    def ratchet_as_sender(self, session: TetraSession) -> MessageChain:
        if session.other_kem_public_key:
            public_kem = mlkem.MLKEM768PublicKey.from_public_bytes(session.other_kem_public_key)
            shared_secret, encapsulation = public_kem.encapsulate()
            kem = KEMExchange(
                receiver_public_key=session.other_kem_public_key,
                encapsulation=encapsulation,
                shared_secret=shared_secret,
            )
        else:
            kem = KEMExchange()
        private_key = self.generate_private_key()
        ec_private = ec.derive_private_key(int.from_bytes(private_key, "big"), self.CURVE)
        root_key, chain_key = self.derive_root_chain(
            session.current_pair.root_key,
            label=b"TetraRatchet-",
            conversation=session.send_conversation,
            receiver_public_key=session.other_ecdh_public_key,
            sender_public_key=ec_private.public_key().public_numbers().x.to_bytes(32, "big"),
            shared_secret=ec_private.exchange(ec.ECDH(), self.load_public_key(session.other_ecdh_public_key)),
            kem=kem,
        )
        session.current_pair = RatchetPair(root_key=root_key, private_key=private_key)
        session.kem_encapsulation = kem.encapsulation
        session.send_index = 0
        return MessageChain(head_key=chain_key)

    def ratchet_as_receiver(self, session: TetraSession, *, message: TetraMessage) -> bytes:
        if message.kem_encapsulation:
            kem_private = mlkem.MLKEM768PrivateKey.from_seed_bytes(session.kem_seed)
            kem = KEMExchange(
                receiver_public_key=kem_private.public_key().public_bytes_raw(),
                encapsulation=message.kem_encapsulation,
                shared_secret=kem_private.decapsulate(message.kem_encapsulation),
            )
        else:
            kem = KEMExchange()
        ec_private = ec.derive_private_key(int.from_bytes(session.current_pair.private_key, "big"), self.CURVE)
        root_key, chain_key = self.derive_root_chain(
            session.current_pair.root_key,
            label=b"TetraRatchet-",
            conversation=session.receive_conversation,
            receiver_public_key=ec_private.public_key().public_numbers().x.to_bytes(32, "big"),
            sender_public_key=message.ecdh_public_key,
            shared_secret=ec_private.exchange(ec.ECDH(), self.load_public_key(message.ecdh_public_key)),
            kem=kem,
        )
        chain, message_key = self.take_message_key(MessageChain(head_key=chain_key), index=message.message_index)
        session.current_pair = RatchetPair(root_key=root_key, private_key=session.current_pair.private_key)
        session.receive_chain = chain
        session.other_ecdh_public_key = message.ecdh_public_key
        session.other_kem_public_key = message.kem_public_key or session.other_kem_public_key
        session.send_chain = None
        return message_key

    def start_session(
        self, bundle: TetraPrekeyBundle, *, us: ConversationParty, them: ConversationParty
    ) -> TetraSession:
        private_key = self.generate_private_key()
        ec_private = ec.derive_private_key(int.from_bytes(private_key, "big"), self.CURVE)
        kem_public = mlkem.MLKEM1024PublicKey.from_public_bytes(bundle.kem_prekey)
        shared_secret, encapsulation = kem_public.encapsulate()
        send_conversation = self.encode_conversation(us, second=them)
        root_key, chain_key = self.derive_root_chain(
            bytes(32),
            label=b"TetraStart-",
            conversation=send_conversation,
            receiver_public_key=bundle.ecdh_prekey,
            sender_public_key=ec_private.public_key().public_numbers().x.to_bytes(32, "big"),
            shared_secret=ec_private.exchange(ec.ECDH(), self.load_public_key(bundle.ecdh_prekey)),
            kem=KEMExchange(
                receiver_public_key=bundle.kem_prekey, encapsulation=encapsulation, shared_secret=shared_secret
            ),
        )
        return TetraSession(
            prekey_hash=bundle.prekey_hash,
            send_conversation=send_conversation,
            receive_conversation=self.encode_conversation(them, second=us),
            other_device_public_key=bundle.device_public_key,
            other_ecdh_public_key=bundle.ecdh_prekey,
            current_pair=RatchetPair(root_key=root_key, private_key=private_key),
            kem_encapsulation=encapsulation,
            send_chain=MessageChain(head_key=chain_key),
        )

    def accept_session(
        self, message: TetraMessage, *, identity: NGMIdentity, us: ConversationParty, them: ConversationParty
    ) -> TetraSession:
        ec_private = ec.derive_private_key(int.from_bytes(identity.prekey_private_key, "big"), self.CURVE)
        kem_private = mlkem.MLKEM1024PrivateKey.from_seed_bytes(identity.kem_seed)
        receive_conversation = self.encode_conversation(them, second=us)
        root_key, chain_key = self.derive_root_chain(
            bytes(32),
            label=b"TetraStart-",
            conversation=receive_conversation,
            receiver_public_key=ec_private.public_key().public_numbers().x.to_bytes(32, "big"),
            sender_public_key=message.ecdh_public_key,
            shared_secret=ec_private.exchange(ec.ECDH(), self.load_public_key(message.ecdh_public_key)),
            kem=KEMExchange(
                receiver_public_key=kem_private.public_key().public_bytes_raw(),
                encapsulation=message.kem_encapsulation,
                shared_secret=kem_private.decapsulate(message.kem_encapsulation),
            ),
        )
        return TetraSession(
            send_conversation=self.encode_conversation(us, second=them),
            receive_conversation=receive_conversation,
            other_device_public_key=them.device_public_key,
            other_ecdh_public_key=message.ecdh_public_key,
            other_kem_public_key=message.kem_public_key,
            current_pair=RatchetPair(root_key=root_key, private_key=identity.prekey_private_key),
            receive_chain=MessageChain(head_key=chain_key),
        )
