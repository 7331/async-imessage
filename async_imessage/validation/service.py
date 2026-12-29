from collections.abc import Callable
import hmac
import plistlib
import secrets

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
import httpx
from pydantic import Field

from async_imessage.configuration import Settings
from async_imessage.models import IMessageModel
from async_imessage.request_sender import RequestSender
from async_imessage.validation.cipher import ValidationCipher


class SessionInfoReply(IMessageModel):
    status: int | None = None
    session_info: bytes | None = Field(None, alias="session-info")


class ValidationService:
    """Generates the Mac validation stamp required for IDS registration."""

    def __init__(
        self,
        settings: Settings,
        *,
        httpx_client: httpx.AsyncClient,
        draw_bytes: Callable[[int], bytes] = secrets.token_bytes,
    ) -> None:
        self.sender = RequestSender(httpx_client)
        self.draw_bytes = draw_bytes
        self.cipher = ValidationCipher()
        self.hardware = self.serialize_hardware(settings.os_build)

    async def generate_validation_data(self) -> bytes:
        public_key = await self.fetch_public_key()
        outer_key = self.draw_bytes(16)
        hmac_key = self.draw_bytes(20)
        inner_key = self.draw_bytes(16)
        slot = self.draw_bytes(16)
        request = self.build_session_info_request(
            public_key, outer_key=outer_key, hmac_key=hmac_key, inner_key=inner_key, slot=slot
        )
        session_info = await self.exchange_session_info(request)
        body, server_certificate = self.cipher.decrypt_session_info(session_info, inner_key=inner_key)
        return self.build_stamp(body, server_certificate=server_certificate)

    async def fetch_public_key(self) -> rsa.RSAPublicKey:
        response = await self.sender.get(
            "http://static.ess.apple.com/identity/validation/cert-1.0.plist",
            headers={"Accept": "*/*", "User-Agent": "com.apple.identityservicesd/1.0"},
        )
        self.sender.raise_for_status(response)
        match plistlib.loads(response.content).get("cert"):
            case bytes() as certificate_chain:
                pass
            case _:
                raise ValueError("validation certificate reply has no cert chain")
        certificates: list[x509.Certificate] = []
        position, length_bytes = 4, 2
        while position < len(certificate_chain):
            start = position + length_bytes
            end = start + int.from_bytes(certificate_chain[position:start], "big")
            certificates.append(x509.load_der_x509_certificate(certificate_chain[start:end]))
            position, length_bytes = end, 4
        match certificates[-1].public_key():
            case rsa.RSAPublicKey() as key:
                return key
            case _:
                raise TypeError("validation certificate holds no RSA key")

    async def exchange_session_info(self, request: bytes) -> bytes:
        response = await self.sender.post(
            "https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/initializeValidation",
            headers={
                "Accept": "*/*",
                "Content-Type": "application/x-apple-plist",
                "User-Agent": "com.apple.identityservicesd/1.0",
            },
            content=plistlib.dumps({"session-info-request": request}),
        )
        self.sender.raise_for_status(response)
        document = SessionInfoReply.model_validate(plistlib.loads(response.content))
        if document.session_info is None or document.status not in (None, 0):
            raise RuntimeError(f"initializeValidation rejected with status {document.status}")
        return document.session_info

    def build_session_info_request(
        self, public_key: rsa.RSAPublicKey, *, outer_key: bytes, hmac_key: bytes, inner_key: bytes, slot: bytes
    ) -> bytes:
        wrapped = public_key.encrypt(
            outer_key + hmac_key,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
        )
        field = self.cipher.encrypt_session_request(inner_key, outer_key=outer_key, slot=slot)
        return b"".join(
            (
                bytes.fromhex("01084b2c91481d9b7da0"),
                wrapped,
                slot,
                len(field).to_bytes(4, "big"),
                field,
                hmac.digest(hmac_key, field, "sha1"),
            )
        )

    def serialize_hardware(self, os_build: str) -> bytes:
        parts = (
            b"MacBookAir8,1\x00",
            b"C02YT1YMJK7M\x00",
            b"11D299A5-CF0B-544D-BAD3-7AC7A6E452D7\x00",
            b"FCDB63B5-D208-4AEE-B368-3DE952B911FF\x00",
            b"Mac-827FAC58A8FDFA22\x00",
            os_build.encode() + b"\x00",
        )
        encrypted = (
            bytes.fromhex("737919efe5a87f17236814c89c90b0495d"),
            bytes.fromhex("8c682e3f79901fe570e9d3005aba993a79"),
            bytes.fromhex("56f24e0c0b2e491746425841e643e07f63"),
            bytes.fromhex("57d04d9dd686"),
            bytes.fromhex("c16175da07225f337ff7a6c8b7fb9f4c1d"),
            b"C02923200KVKN3YAG",
            bytes.fromhex("08aa7844e8889c160076f9dbadb3638e43"),
        )
        return b"".join(
            (
                bytes([len(parts[0])]) + parts[0],
                bytes.fromhex("a483e711471c"),
                *(bytes([len(part)]) + part for part in parts[1:]),
                b"\x00\x00\x00\x00",
                *(bytes([len(item)]) + item for item in encrypted),
            )
        )

    def build_stamp(self, body: bytes, *, server_certificate: bytes) -> bytes:
        scrambled = self.cipher.scramble_body(
            self.hardware, random_padding=self.draw_bytes(self.cipher.HARDWARE_MAXIMUM_BYTES - len(self.hardware))
        )
        blob = b"".join(
            (
                bytes([5]),
                (1).to_bytes(4, "big"),
                len(scrambled).to_bytes(4, "big"),
                scrambled,
                len(server_certificate).to_bytes(8, "big"),
                server_certificate,
            )
        )
        random = self.draw_bytes(16)
        signature = self.cipher.sign_validation_body(body, random=random, blob=blob)
        return bytes([2]) + random + signature + len(blob).to_bytes(4, "big") + blob
