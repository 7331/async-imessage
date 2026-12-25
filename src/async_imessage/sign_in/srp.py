import hashlib
import hmac

from pydantic import BaseModel, Field

from async_imessage.configuration import BITS_PER_BYTE
from async_imessage.errors import EncryptionError, ProtocolError
from async_imessage.sign_in.constants import SRP, SRPPasswordProtocol


class SRPProof(BaseModel, frozen=True):
    """Our proof that we know the password, and the proof Apple has to send back. Check Apple's before you trust
    anything it sent: it is all that says the other end is Apple."""

    client_proof: bytes = Field(repr=False)
    expected_server_proof: bytes = Field(repr=False)
    session_key: bytes = Field(repr=False)

    def verify_server_proof(self, server_proof: bytes) -> None:
        if not hmac.compare_digest(self.expected_server_proof, server_proof):
            raise EncryptionError("the server's SRP proof M2 does not match the one this exchange calls for")


def pad_to_group_width(value: int) -> bytes:
    return value.to_bytes(SRP.group_bytes, "big")


def encode_minimal(value: int) -> bytes:
    """In as few bytes as it takes."""
    return value.to_bytes((value.bit_length() + BITS_PER_BYTE - 1) // BITS_PER_BYTE, "big")


def derive_password_secret(password: str, *, salt: bytes, iterations: int, protocol: SRPPasswordProtocol) -> bytes:
    """Stretch the password. The older protocol stretches its digest, the newer one that digest written as hex."""
    digest = hash_with_group_digest(password.encode())
    secret = digest.hex().encode() if protocol is SRPPasswordProtocol.S2K_FO else digest
    return hashlib.pbkdf2_hmac(SRP.hash_algorithm, secret, salt, iterations, dklen=SRP.hash_bytes)


def hash_with_group_digest(data: bytes) -> bytes:
    return hashlib.new(SRP.hash_algorithm, data).digest()


class SRPClient:
    """Our side of one password proof. The password itself never leaves this machine."""

    def __init__(self, ephemeral_exponent: bytes) -> None:
        self.exponent = int.from_bytes(ephemeral_exponent, "big")
        self.public_key = pow(SRP.generator, self.exponent, SRP.group_prime)

    def derive_proofs(
        self,
        username: str,
        *,
        password: str,
        salt: bytes,
        iterations: int,
        server_public: bytes,
        protocol: SRPPasswordProtocol,
    ) -> SRPProof:
        prime = SRP.group_prime
        server = int.from_bytes(server_public, "big")
        if server % prime == 0:
            raise ProtocolError("server public value B is congruent to 0 mod N")

        secret = derive_password_secret(password, salt=salt, iterations=iterations, protocol=protocol)
        # x = H(salt || H(":" || p)): Apple leaves the username out here.
        password_scrambler = int.from_bytes(
            hash_with_group_digest(salt + hash_with_group_digest(SRP.scramble_separator + secret)), "big"
        )
        multiplier = int.from_bytes(
            hash_with_group_digest(pad_to_group_width(prime) + pad_to_group_width(SRP.generator)), "big"
        )
        scrambling_parameter = int.from_bytes(
            hash_with_group_digest(pad_to_group_width(self.public_key) + pad_to_group_width(server)), "big"
        )
        if scrambling_parameter == 0:
            raise ProtocolError("SRP scrambling parameter u is zero")

        # S = (B - k * g^x)^(a + u * x) mod N
        base = (server - multiplier * pow(SRP.generator, password_scrambler, prime)) % prime
        shared = pow(base, self.exponent + scrambling_parameter * password_scrambler, prime)
        session_key = hash_with_group_digest(encode_minimal(shared))

        generator_hash = hash_with_group_digest(pad_to_group_width(SRP.generator))
        prime_hash = hash_with_group_digest(pad_to_group_width(prime))
        hashed_together = bytes(left ^ right for left, right in zip(prime_hash, generator_hash, strict=True))
        client_public = encode_minimal(self.public_key)
        client_proof = hash_with_group_digest(
            hashed_together
            + hash_with_group_digest(username.encode())
            + salt
            + client_public
            + encode_minimal(server)
            + session_key
        )
        server_proof = hash_with_group_digest(client_public + client_proof + session_key)
        return SRPProof(client_proof=client_proof, expected_server_proof=server_proof, session_key=session_key)
