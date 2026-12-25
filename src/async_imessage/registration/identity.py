import functools
import ssl
import struct
import time
from pathlib import Path
from typing import Annotated

from cryptography import x509
from cryptography.hazmat import asn1
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, rsa
from pydantic import Field

from async_imessage.configuration import PEM, SETUP_FILES
from async_imessage.errors import ProtocolError
from async_imessage.models import IMessageModel, StateModel, TetraKey
from async_imessage.registration.certificates import encode_pkcs1_der, load_rsa_key
from async_imessage.registration.constants import IDS, RSA_KEYS
from async_imessage.state_files import find_model, read_model, write_model
from async_imessage.tetra import primitives
from async_imessage.tetra.constants import (
    TETRA,
    KeyTransparencyField,
    PrekeyExtensionField,
    PrekeyField,
    PublicDeviceIdentityField,
)
from async_imessage.tetra.protobuf import encode_field, encode_fixed64_field


class NGMIdentity(StateModel):
    """This device's PQ3 keys. The device key signs, and others start sessions with us from the prekeys."""

    device_private_key: TetraKey = Field(repr=False)
    prekey_private_key: TetraKey = Field(repr=False)
    kem_seed: bytes = Field(repr=False)
    prekey_timestamp: float

    @functools.cached_property
    def device_public_key(self) -> bytes:
        return primitives.derive_public_key(self.device_private_key)

    def build_prekey_data(self) -> bytes:
        """The prekeys as we publish them, signed with the device key."""
        ecdh_prekey = primitives.derive_public_key(self.prekey_private_key)
        kem_prekey = mlkem.MLKEM1024PrivateKey.from_seed_bytes(self.kem_seed).public_key().public_bytes_raw()
        timestamp = struct.pack("<d", self.prekey_timestamp)
        ecdh_signature = primitives.sign(
            primitives.build_ecdh_prekey_signature_data(ecdh_prekey, timestamp=timestamp),
            private_key=self.device_private_key,
        )
        registration_signature = primitives.sign(
            primitives.build_registration_signature_data(
                kem_prekey=kem_prekey, ecdh_prekey=ecdh_prekey, timestamp=timestamp, version=TETRA.message_version
            ),
            private_key=self.device_private_key,
        )
        extension = encode_field(PrekeyExtensionField.KEM_PREKEY, value=kem_prekey) + encode_field(
            PrekeyExtensionField.REGISTRATION_SIGNATURE, value=registration_signature
        )
        return b"".join(
            (
                encode_field(PrekeyField.ECDH_PREKEY, value=ecdh_prekey),
                encode_field(PrekeyField.ECDH_SIGNATURE, value=ecdh_signature),
                encode_fixed64_field(PrekeyField.PREKEY_TIMESTAMP, value=timestamp),
                encode_field(PrekeyField.EXTENSION, value=extension),
            )
        )

    def build_key_transparency_data(self) -> bytes:
        """What Apple writes about this device in its public log of keys."""
        identity = encode_field(
            PublicDeviceIdentityField.DEVICE_PUBLIC_KEY, value=self.device_public_key
        ) + encode_field(PublicDeviceIdentityField.TETRA_VERSION, value=TETRA.message_version)
        return b"".join(
            (
                encode_field(KeyTransparencyField.DEVICE_IDENTITY, value=identity),
                encode_field(KeyTransparencyField.NGM_VERSION, value=IDS.ngm_version),
                encode_field(KeyTransparencyField.KEY_TRANSPARENCY_VERSION, value=IDS.key_transparency_version),
            )
        )


def load_or_create_ngm_identity(directory: Path) -> NGMIdentity:
    path = directory / SETUP_FILES.ngm_identity
    if (identity := find_model(path, model_class=NGMIdentity)) is None:
        identity = NGMIdentity(
            device_private_key=primitives.generate_private_key(),
            prekey_private_key=primitives.generate_private_key(),
            kem_seed=mlkem.MLKEM1024PrivateKey.generate().private_bytes_raw(),
            prekey_timestamp=time.time(),
        )
        write_model(path, model=identity)
    return identity


@asn1.sequence
class PublicMessageIdentity:
    """Both public keys of a `MessageIdentity`, the way a registration publishes them."""

    signing_key: Annotated[bytes, asn1.Implicit(1)]
    encryption_key: Annotated[bytes, asn1.Implicit(2)]


class MessageIdentity(StateModel):
    """The keys for the encryption Apple used before PQ3. Apple still asks for them, and we never use them."""

    signing_key: TetraKey = Field(repr=False)
    encryption_key_der: bytes = Field(repr=False)

    def build_public_identity(self) -> bytes:
        signing_key = (
            primitives.load_private_key(self.signing_key)
            .public_key()
            .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        )
        encryption_key = (
            load_rsa_key(self.encryption_key_der, what="the message encryption key")
            .public_key()
            .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
        )
        return asn1.encode_der(
            PublicMessageIdentity(
                signing_key=struct.pack(">H", len(signing_key)) + signing_key,
                encryption_key=struct.pack(">H", len(encryption_key)) + encryption_key,
            )
        )


def load_or_create_message_identity(directory: Path) -> MessageIdentity:
    path = directory / SETUP_FILES.message_identity
    if (identity := find_model(path, model_class=MessageIdentity)) is None:
        encryption_key = rsa.generate_private_key(RSA_KEYS.public_exponent, RSA_KEYS.message_key_bits)
        identity = MessageIdentity(
            signing_key=primitives.generate_private_key(), encryption_key_der=encode_pkcs1_der(encryption_key)
        )
        write_model(path, model=identity)
    return identity


class CertifiedKey(StateModel):
    """An RSA key and the certificate for it."""

    certificate_der: bytes
    key_der: bytes = Field(repr=False)

    @functools.cached_property
    def key(self) -> rsa.RSAPrivateKey:
        return load_rsa_key(self.key_der, what="the key of a certificate")


class PushIdentity(CertifiedKey):
    """Your push certificate, its key, and the push token Apple gave us for it."""

    # Empty until Apple gives the first connection its token.
    token: bytes = b""

    def to_certificate_pem(self) -> str:
        return ssl.DER_cert_to_PEM_cert(self.certificate_der)

    def to_key_pem(self) -> str:
        return self.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        ).decode()


def parse_push_identity(certificate: bytes, *, key: bytes) -> PushIdentity:
    """Your certificate and key, each PEM or DER."""
    is_pem = PEM.certificate_start in certificate
    load = x509.load_pem_x509_certificate if is_pem else x509.load_der_x509_certificate
    try:
        certificate_der = load(certificate).public_bytes(serialization.Encoding.DER)
    except ValueError as error:
        raise ProtocolError(f"the push certificate cannot be read: {error}") from error
    return PushIdentity(
        certificate_der=certificate_der, key_der=encode_pkcs1_der(load_rsa_key(key, what="the push key"))
    )


class IDSIdentity(CertifiedKey):
    """A key and Apple's certificate for it. One signs the registration, and the one we get back signs every lookup."""


class Registration(StateModel):
    """The handle Apple registered this device for, and the certificate it gave us."""

    handle: str
    ids: IDSIdentity


class SetupState(IMessageModel):
    """Everything a sign-up leaves in the state folder."""

    handle: str
    identity: NGMIdentity
    push: PushIdentity
    ids: IDSIdentity


def load_setup_state(directory: Path) -> SetupState:
    registration = read_model(directory / SETUP_FILES.registration, model_class=Registration)
    return SetupState(
        handle=registration.handle,
        identity=read_model(directory / SETUP_FILES.ngm_identity, model_class=NGMIdentity),
        push=read_model(directory / SETUP_FILES.push_identity, model_class=PushIdentity),
        ids=registration.ids,
    )
