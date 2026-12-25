import functools
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from async_imessage.registration.identity import PushIdentity, parse_push_identity


@functools.cache
def generate_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(65537, 2048)


def issue_certificate(name: str, *, issuer: str, is_authority: bool) -> x509.Certificate:
    """A certificate good for 2026. They all share one key, so only the names and rights in them differ."""
    start = datetime(2026, 1, 1, tzinfo=UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(generate_key().public_key())
        .serial_number(1)
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=is_authority, path_length=None), critical=True)
        .sign(generate_key(), hashes.SHA256())
    )


def create_push_identity() -> PushIdentity:
    certificate = issue_certificate("push", issuer="push", is_authority=False)
    return parse_push_identity(
        certificate.public_bytes(serialization.Encoding.PEM),
        key=generate_key().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ),
    )
