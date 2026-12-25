import hashlib
import secrets
import struct
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from async_imessage.configuration import PEM
from async_imessage.crypto import sign_sha1
from async_imessage.errors import ProtocolError
from async_imessage.models import IMessageModel
from async_imessage.registration.constants import IDS, RSA_KEYS


def generate_registration_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(RSA_KEYS.public_exponent, RSA_KEYS.registration_key_bits)


def build_certificate_request_der(key: rsa.RSAPrivateKey, *, user_id: str) -> bytes:
    """Apple wants the SHA-1 of the user id as the name in the request."""
    name = hashlib.sha1(user_id.encode(), usedforsecurity=False).hexdigest()
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)]))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )


def encode_pkcs1_der(key: rsa.RSAPrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
    )


def load_rsa_key(key: bytes, *, what: str) -> rsa.RSAPrivateKey:
    """Read an RSA private key, PEM or DER."""
    load = serialization.load_pem_private_key if PEM.start in key else serialization.load_der_private_key
    try:
        loaded = load(key, password=None)
    except (ValueError, TypeError) as error:
        raise ProtocolError(f"{what} is not an RSA private key: {error}") from error
    if not isinstance(loaded, rsa.RSAPrivateKey):
        raise ProtocolError(f"{what} is not an RSA private key")
    return loaded


class RequestSignature(IMessageModel):
    """A signature over one request, and the nonce that makes it good for that request only."""

    nonce: bytes
    signature: bytes


def sign_ids_request(key: rsa.RSAPrivateKey, *, bag_key: str, body: bytes, push_token: bytes) -> RequestSignature:
    time_milliseconds = time.time_ns() // IDS.nanoseconds_per_millisecond
    nonce = IDS.nonce_prefix + struct.pack(">Q", time_milliseconds) + secrets.token_bytes(IDS.nonce_random_bytes)
    payload = nonce + build_signed_parts(bag_key, body=body, push_token=push_token)
    return RequestSignature(nonce=nonce, signature=IDS.signature_prefix + sign_sha1(key, data=payload))


def build_signed_parts(bag_key: str, *, body: bytes, push_token: bytes) -> bytes:
    """What every signature of a request covers, each part behind its length. The empty one is the address's query,
    which none of our requests has."""
    parts = (bag_key.encode(), b"", body, push_token)
    return b"".join(struct.pack(">I", len(part)) + part for part in parts)
