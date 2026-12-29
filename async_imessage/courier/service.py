import base64
from datetime import UTC, datetime
import gzip
import hashlib
import plistlib
import secrets
import struct
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from async_imessage.courier.client import Courier
from async_imessage.courier.enums import MadridCommand, NotificationField
from async_imessage.courier.models import Envelope, EnvelopeDevice, LookupReply, PackedPacket
from async_imessage.enums import EncryptionMode
from async_imessage.models import CertifiedKey, Device, DeviceProfile, TextMessage
from async_imessage.tetra.service import TetraService


class MadridService:
    """Builds and parses iMessage Madrid envelopes, handles, text payloads, and IDS lookups."""

    def __init__(self) -> None:
        self.tetra = TetraService()

    def format_user_agent(self, profile: DeviceProfile) -> str:
        return f"[macOS,{profile.os_version},{profile.os_build},{profile.hardware_model}]"

    def sign_ids_request(self, key_der: bytes, *, bag_key: str, body: bytes, push_token: bytes) -> tuple[bytes, bytes]:
        match serialization.load_der_private_key(key_der, password=None):
            case rsa.RSAPrivateKey() as key:
                pass
            case _:
                raise TypeError("expected an RSA private key")
        nonce = b"\x01" + struct.pack(">Q", round(datetime.now(UTC).timestamp() * 1_000)) + secrets.token_bytes(8)
        parts = (bag_key.encode(), b"", body, push_token)
        signed_parts = b"".join(struct.pack(">I", len(part)) + part for part in parts)
        signature = b"\x01\x01" + key.sign(nonce + signed_parts, padding.PKCS1v15(), hashes.SHA1())
        return nonce, signature

    def normalize_handle(self, raw: str) -> str:
        text = raw.strip()
        if text.startswith(("mailto:", "tel:")):
            return text
        if "@" in text:
            return f"mailto:{text}"
        number = text.translate(str.maketrans("", "", "- ()."))
        if not number.removeprefix("+").isdecimal():
            raise ValueError(f"{raw!r} is neither an email address nor a phone number")
        return f"tel:{number}"

    def build_text_payload(self, *, text: str, handles: list[str], guid: str, subject: str | None) -> bytes:
        document: dict[str, object] = {"gv": "8", "p": handles, "pv": 0, "r": guid, "t": text, "v": "1"}
        if subject:
            document["s"] = subject
        return gzip.compress(plistlib.dumps(document, fmt=plistlib.FMT_BINARY), compresslevel=9, mtime=0)

    def parse_text_message(self, data: bytes, *, sender: str, timestamp_nanoseconds: int | None) -> TextMessage | None:
        raw = gzip.decompress(data) if data.startswith(b"\x1f\x8b") else data
        document = plistlib.loads(raw)
        if "t" not in document or any(key in document for key in ("typing", "amt", "bid")):
            return None
        return TextMessage.model_validate(document | {"sender": sender, "timestamp_nanoseconds": timestamp_nanoseconds})

    def build_message_envelope(
        self,
        command: MadridCommand,
        *,
        guid: str,
        message_id: int,
        sender: str,
        user_agent: str,
        devices: list[EnvelopeDevice],
        encryption_mode: EncryptionMode | None,
    ) -> bytes:
        document: dict[str, object] = {
            "U": uuid.UUID(guid).bytes,
            "c": int(command),
            "dtl": [device.model_dump(by_alias=True, exclude_defaults=True) for device in devices],
            "fcn": 1,
            "i": message_id,
            "sP": sender,
            "ua": user_agent,
            "v": 8,
        }
        if encryption_mode is not None:
            document["E"] = encryption_mode.value
        return plistlib.dumps(document, fmt=plistlib.FMT_BINARY)

    def parse_envelope(self, courier: Courier, *, packet: PackedPacket) -> Envelope | None:
        madrid_hash = hashlib.sha1(b"com.apple.madrid", usedforsecurity=False).digest()
        if courier.get_field_bytes(packet, field_id=NotificationField.TOPIC_HASH) != madrid_hash:
            return None
        return Envelope.model_validate(
            plistlib.loads(courier.get_field_bytes(packet, field_id=NotificationField.PAYLOAD))
        )

    def build_lookup_envelope(
        self,
        handles: list[str],
        *,
        guid: str,
        push_token: bytes,
        signer: CertifiedKey,
        self_handle: str,
        user_agent: str,
        query_url: str = "https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/query",
    ) -> bytes:
        body = gzip.compress(plistlib.dumps({"uris": handles}), compresslevel=9, mtime=0)
        nonce, signature = self.sign_ids_request(signer.key_der, bag_key="id-query", body=body, push_token=push_token)
        headers = {
            "x-id-sig": base64.b64encode(signature).decode(),
            "x-id-nonce": base64.b64encode(nonce).decode(),
            "x-id-cert": base64.b64encode(signer.certificate_der).decode(),
            "x-id-self-uri": self_handle,
            "x-push-token": base64.b64encode(push_token).decode(),
            "x-protocol-version": "1640",
            "user-agent": f"com.apple.madrid-lookup {user_agent}",
            "x-required-for-message": "true",
            "x-result-expected": "true",
            "Content-Encoding": "gzip",
        }
        return plistlib.dumps(
            {
                "U": uuid.UUID(guid).bytes,
                "b": body,
                "c": int(MadridCommand.ID_QUERY),
                "cT": "application/x-apple-plist",
                "h": headers,
                "u": query_url,
                "v": 2,
            },
            fmt=plistlib.FMT_BINARY,
        )

    def parse_lookup_reply(self, envelope: Envelope) -> list[Device]:
        if envelope.body is None:
            raise ValueError("lookup reply has no body")
        raw = gzip.decompress(envelope.body) if envelope.body.startswith(b"\x1f\x8b") else envelope.body
        reply = LookupReply.model_validate(plistlib.loads(raw))
        if reply.status != 0:
            raise RuntimeError(f"lookup failed with status {reply.status}")
        devices: list[Device] = []
        for handle, entry in reply.results.items():
            for identity in entry.identities:
                bundle = (
                    None
                    if identity.prekey_data is None or identity.device_identity is None
                    else self.tetra.parse_prekey_bundle(identity.prekey_data, device_identity=identity.device_identity)
                )
                devices.append(
                    Device(
                        handle=handle,
                        push_token=identity.push_token,
                        session_token=identity.session_token,
                        prekey_bundle=bundle,
                    )
                )
        return devices
