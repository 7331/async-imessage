import hashlib

from async_imessage.sign_in.enums import SRPPasswordProtocol

# RFC 5054 2048-bit SRP-6a group prime.
SRP_GROUP_PRIME = int(
    "ac6bdb41324a9a9bf166de5e1389582faf72b6651987ee07fc3192943db56050"
    "a37329cbb4a099ed8193e0757767a13dd52312ab4b03310dcd7f48a9da04fd50"
    "e8083969edb767b0cf6095179a163ab3661a05fbd5faaae82918a9962f0b93b8"
    "55f97993ec975eeaa80d740adbf4ff747359d041d5c33ea71d281e446b14773b"
    "ca97b43a23fb801676bd207a436c6481f1d2b9078717461a5b9d32e688f87748"
    "544523b524b0d57d5ea77a2775d2ecfa032cfbdbf52fb3786160279004e57ae6"
    "af874e7303ce53299ccc041c7bc308d82a5698f3a8d0c38271ae35f8e9dbfbb6"
    "94b5c803d89f7ae435de236d525f54759b65e372fcd68ef20fa7111f9e4aff73",
    16,
)
SRP_GROUP_BYTES = 256
SRP_GENERATOR = 2


class SRPClient:
    """Client half of Apple's 2048-bit SRP-6a password proof."""

    def __init__(self, ephemeral_exponent: bytes) -> None:
        self.exponent = int.from_bytes(ephemeral_exponent, "big")
        self.public_key = pow(SRP_GENERATOR, self.exponent, SRP_GROUP_PRIME)

    def derive_proofs(
        self,
        username: str,
        *,
        password: str,
        salt: bytes,
        iterations: int,
        server_public: bytes,
        protocol: SRPPasswordProtocol,
    ) -> tuple[bytes, bytes, bytes]:
        prime = SRP_GROUP_PRIME
        server = int.from_bytes(server_public, "big")
        if server % prime == 0:
            raise ValueError("server public value B is congruent to 0 mod N")

        digest = hashlib.sha256(password.encode()).digest()
        secret = hashlib.pbkdf2_hmac(
            "sha256",
            digest.hex().encode() if protocol is SRPPasswordProtocol.S2K_FO else digest,
            salt,
            iterations,
            dklen=32,
        )
        password_scrambler = int.from_bytes(
            hashlib.sha256(salt + hashlib.sha256(b":" + secret).digest()).digest(), "big"
        )
        multiplier = int.from_bytes(
            hashlib.sha256(
                prime.to_bytes(SRP_GROUP_BYTES, "big") + SRP_GENERATOR.to_bytes(SRP_GROUP_BYTES, "big")
            ).digest(),
            "big",
        )
        scrambling_parameter = int.from_bytes(
            hashlib.sha256(
                self.public_key.to_bytes(SRP_GROUP_BYTES, "big") + server.to_bytes(SRP_GROUP_BYTES, "big")
            ).digest(),
            "big",
        )
        if scrambling_parameter == 0:
            raise ValueError("SRP scrambling parameter u is zero")

        base = (server - multiplier * pow(SRP_GENERATOR, password_scrambler, prime)) % prime
        shared = pow(base, self.exponent + scrambling_parameter * password_scrambler, prime)
        session_key = hashlib.sha256(shared.to_bytes((shared.bit_length() + 7) // 8, "big")).digest()

        generator_hash = hashlib.sha256(SRP_GENERATOR.to_bytes(SRP_GROUP_BYTES, "big")).digest()
        prime_hash = hashlib.sha256(prime.to_bytes(SRP_GROUP_BYTES, "big")).digest()
        hashed_together = bytes(left ^ right for left, right in zip(prime_hash, generator_hash, strict=True))
        client_public = self.public_key.to_bytes((self.public_key.bit_length() + 7) // 8, "big")
        client_proof = hashlib.sha256(
            hashed_together
            + hashlib.sha256(username.encode()).digest()
            + salt
            + client_public
            + server.to_bytes((server.bit_length() + 7) // 8, "big")
            + session_key
        ).digest()
        expected_server_proof = hashlib.sha256(client_public + client_proof + session_key).digest()
        return client_proof, expected_server_proof, session_key
