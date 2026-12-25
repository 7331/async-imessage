import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def sign_sha1(key: rsa.RSAPrivateKey, *, data: bytes) -> bytes:
    return key.sign(data, padding.PKCS1v15(), hashes.SHA1())


def encrypt_oaep_sha1(public_key: rsa.RSAPublicKey, *, data: bytes) -> bytes:
    return public_key.encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None))


def encode_base64(value: bytes) -> str:
    return base64.b64encode(value).decode()
