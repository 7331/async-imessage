from collections.abc import Sequence

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from async_imessage.errors import ProtocolError


def verify_certificate_chain(certificates: Sequence[x509.Certificate], *, roots: Sequence[x509.Certificate]) -> None:
    """Check that each certificate is signed by the one before it, and the first by one of our roots. The library's own
    check takes no SHA-1, which Apple still uses."""
    issuer = next((root for root in roots if root.subject == certificates[0].issuer), None)
    if issuer is None:
        raise ProtocolError(f"we do not know the root of {certificates[0].subject.rfc4514_string()}")
    for certificate in certificates:
        is_authority = issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        if certificate.issuer != issuer.subject or not is_authority or certificate.signature_hash_algorithm is None:
            raise ProtocolError(
                f"{issuer.subject.rfc4514_string()} may not issue {certificate.subject.rfc4514_string()}"
            )
        get_rsa_key(issuer).verify(
            certificate.signature,
            certificate.tbs_certificate_bytes,
            padding.PKCS1v15(),
            certificate.signature_hash_algorithm,
        )
        issuer = certificate


def verify_signature(message: bytes, *, signature: bytes, certificate: x509.Certificate) -> None:
    get_rsa_key(certificate).verify(signature, message, padding.PKCS1v15(), hashes.SHA256())


def get_rsa_key(certificate: x509.Certificate) -> rsa.RSAPublicKey:
    if not isinstance(key := certificate.public_key(), rsa.RSAPublicKey):
        raise ProtocolError(f"{certificate.subject.rfc4514_string()} holds no RSA key")
    return key
