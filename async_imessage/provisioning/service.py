import base64
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
import hashlib
import plistlib
import secrets
import uuid

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import httpx
from pydantic import AliasPath, Field

from async_imessage.configuration import Settings
from async_imessage.models import AnisetteData, DeviceIdentity, DeviceProvisioning, IMessageModel
from async_imessage.provisioning.one_time_password import OneTimePasswordCipher
from async_imessage.request_sender import RequestSender


class ProvisioningAddresses(IMessageModel):
    start_url: str = Field(validation_alias=AliasPath("urls", "midStartProvisioning"))
    finish_url: str = Field(validation_alias=AliasPath("urls", "midFinishProvisioning"))


class FinishResponse(IMessageModel):
    ptm: str
    transport_key: str = Field(alias="tk")
    routing_info: int | str = Field(alias="X-Apple-I-MD-RINFO")


SPIM_KEY = bytes.fromhex("5b9c0d2343a4f2a1a128e10d95faa90a")
SPIM_INITIAL_VALUE = bytes.fromhex("dc8eb099f5e55f7c317d1dbf37c7016a")
SPIM_SIGNATURE_MASK = bytes.fromhex(
    "dad7c7fc7ba1597b8d7a1a4d35f39d3f840d6954e50519036c83374d1758a7eb"
    "5d295275c6c1351d22cd6ba3fa7ec2ad88071b756433b8d1f4a2853c32c5ef93"
)
SPIM_KEY_MASK = bytes.fromhex("bbb0f5304a92d801cefc91f5b0c305c2")
SPIM_SIGNATURE_ORDER = bytes.fromhex(
    "163e0d3b301906081d17040c072f25263f311b12221f202a27102e01371e211a"
    "051c39181136352b23383a0f03330013243c150b32282d14292c02090a0e343d"
)
SPIM_INGEST_INVERSE_COLUMNS = (
    (0x72, 0xE4, 0x28, 0x67, 0x2A, 0x6C, 0x5F, 0xC3),
    (0x76, 0x0E, 0x12, 0x08, 0xF7, 0x79, 0xD9, 0xC9),
    (0xB8, 0xB1, 0x98, 0xE3, 0xE6, 0x84, 0x73, 0x49),
    (0x12, 0x7A, 0xD3, 0x6F, 0xE4, 0x1F, 0x7E, 0x8A),
)
CLIENT_SECRET_KEY = bytes.fromhex("e3cb8696dcd69240310091ae69ed2ac2")
CLIENT_SECRET_INITIAL_VALUE = bytes.fromhex("5c022d990dfaacbea694e44d35c33187")
SPIM_SIGNATURE_KEY = bytes.fromhex("15d665c629357ea0a16e56fcb8c4523b")
CPIM_SEAL_CONSTANT = bytes.fromhex("3795020c05f77009cbfeaa78a5bcb3175bad60b9deaaaa8d")
PTM_KEY_UNWRAP_KEY = bytes.fromhex("87fd495171c65b9a871ee16561d68bb8")
SPIM_HEADER_BYTES = 8
SPIM_PAYLOAD_BYTES = 240
SPIM_TRAILING_END = 76
PTM_HEADER_BYTES = 24
AES_BLOCK_BYTES = 16


def multiply_binary_matrix(columns: Sequence[int], *, value: int) -> int:
    result = 0
    for bit in range(8):
        if value & (1 << bit):
            result ^= columns[bit]
    return result


class ProvisioningService:
    """Provisions a device with Apple's GrandSlam service and derives per-request Anisette headers."""

    def __init__(self, *, httpx_client: httpx.AsyncClient) -> None:
        self.sender = RequestSender(httpx_client)
        self.one_time_password = OneTimePasswordCipher()

    async def provision(
        self, device: DeviceIdentity, *, draw_bytes: Callable[[int], bytes] = secrets.token_bytes, dsid: int = -2
    ) -> DeviceProvisioning:
        headers = {
            "Accept": "*/*",
            "User-Agent": "akd/1.0 CFNetwork/3860.600.21 Darwin/25.5.0",
            "Content-Type": "application/x-www-form-urlencoded",
            "Connection": "keep-alive",
            "X-Mme-Device-Id": device.unique_device_id,
            "X-MMe-Client-Info": device.client_info,
            "X-Apple-I-MD-LU": device.local_user_uuid,
            "X-Apple-Client-App-Name": "Setup",
        }
        lookup_response = await self.sender.get("https://gsa.apple.com/grandslam/GsService2/lookup", headers=headers)
        self.sender.raise_for_status(lookup_response)
        addresses = ProvisioningAddresses.model_validate(plistlib.loads(lookup_response.content))

        started = await self.sender.post(
            addresses.start_url,
            headers={**headers, "X-Apple-I-Client-Time": datetime.now(UTC).isoformat(timespec="seconds")},
            content=plistlib.dumps({"Header": {}, "Request": {}}),
        )
        match self.sender.read_grand_slam_response(started).get("spim"):
            case str() as spim:
                pass
            case _:
                raise ValueError("GrandSlam start response has no spim")
        spim_payload, spim_trailing = self.parse_spim(base64.b64decode(spim))
        session_key = self.extract_session_key(spim_payload)
        gate = draw_bytes(32)
        client_secret = draw_bytes(32)
        machine_identifier = draw_bytes(60)
        initial_value = draw_bytes(16)
        tail = draw_bytes(12)
        sealed_secret = (
            Cipher(algorithms.AES128(CLIENT_SECRET_KEY), modes.CBC(CLIENT_SECRET_INITIAL_VALUE))
            .encryptor()
            .update(bytes(byte ^ 0x33 for byte in client_secret))
        )
        plain = b"".join(
            (
                (32).to_bytes(4, "big"),
                sealed_secret,
                (32).to_bytes(4, "big"),
                gate,
                machine_identifier,
                dsid.to_bytes(8, "big", signed=True),
                (int(datetime.now(UTC).timestamp()) & 0xFFFF_FFFF).to_bytes(4, "big"),
                (1).to_bytes(4, "big"),
                tail,
            )
        )
        cpim = self.build_cpim(session_key, plain=plain, initial_value=initial_value, trailing=spim_trailing)

        finished = await self.sender.post(
            addresses.finish_url,
            headers={**headers, "X-Apple-I-Client-Time": datetime.now(UTC).isoformat(timespec="seconds")},
            content=plistlib.dumps({"Header": {}, "Request": {"cpim": base64.b64encode(cpim).decode()}}),
        )
        finish = FinishResponse.model_validate(self.sender.read_grand_slam_response(finished))
        ptm_seed, ptm_payload = self.parse_ptm(base64.b64decode(finish.ptm))
        key = self.encrypt_session_blocks(
            base64.b64decode(finish.transport_key), session_key=session_key, initial_value=bytes(AES_BLOCK_BYTES)
        )
        plaintext = self.decrypt_ptm(ptm_payload, key=key, seed=ptm_seed)
        metadata_length = int.from_bytes(plaintext[:4], "big")
        if plaintext[metadata_length + 8 : metadata_length + 40] != gate:
            raise ValueError("Apple's provisioning answer does not repeat the value we sent")
        routing = str(finish.routing_info).strip()
        return DeviceProvisioning(
            client_secret=client_secret,
            metadata=plaintext[4 : 4 + metadata_length],
            machine_identifier=machine_identifier,
            routing_info=routing if routing.isdecimal() else str(int.from_bytes(base64.b64decode(routing), "big")),
        )

    def parse_spim(self, data: bytes) -> tuple[bytes, bytes]:
        if len(data) < SPIM_HEADER_BYTES:
            raise ValueError(f"invalid spim framing: {len(data)} bytes, fewer than {SPIM_HEADER_BYTES}")
        payload_length = int.from_bytes(data[4:SPIM_HEADER_BYTES], "big")
        if payload_length != SPIM_PAYLOAD_BYTES or len(data) < SPIM_HEADER_BYTES + SPIM_PAYLOAD_BYTES:
            raise ValueError(f"invalid spim framing: expected {SPIM_PAYLOAD_BYTES} payload bytes, got {payload_length}")
        end = SPIM_HEADER_BYTES + SPIM_PAYLOAD_BYTES
        return data[SPIM_HEADER_BYTES:end], data[end:]

    def parse_ptm(self, data: bytes) -> tuple[bytes, bytes]:
        if len(data) < PTM_HEADER_BYTES:
            raise ValueError(f"invalid ptm framing: {len(data)} bytes, fewer than {PTM_HEADER_BYTES}")
        payload_length = int.from_bytes(data[PTM_HEADER_BYTES - 4 : PTM_HEADER_BYTES], "big")
        if len(data) < PTM_HEADER_BYTES + payload_length:
            raise ValueError(f"invalid ptm framing: truncated at {len(data)} bytes")
        return data[4:20], data[PTM_HEADER_BYTES : PTM_HEADER_BYTES + payload_length]

    def extract_session_key(self, payload: bytes) -> bytes:
        decrypted = Cipher(algorithms.AES128(SPIM_KEY), modes.CBC(SPIM_INITIAL_VALUE)).decryptor().update(payload)
        reversed_words = b"".join(decrypted[start : start + 4][::-1] for start in range(0, len(decrypted), 4))
        key_material = bytes(
            left ^ right for left, right in zip(reversed_words[0xB0:0xF0], SPIM_SIGNATURE_MASK, strict=True)
        )
        signature = bytes(key_material[index] for index in SPIM_SIGNATURE_ORDER)
        first_order = (6, 0, 1, 2, 3, 4, 5, 7)
        inverse_maps: list[list[int]] = []
        for position in range(4):
            if position == 0:
                words = (signature[index] for index in first_order)
            else:
                offset = 8 * position
                words = (signature[offset + bit] for bit in range(8))
            columns = [((word << bit) ^ ((word << bit) >> 8)) & 0xFF for bit, word in enumerate(words)]
            inverse = [0] * 256
            for value in range(256):
                inverse[multiply_binary_matrix(columns, value=value)] = value
            inverse_maps.append(inverse)
        return bytes(
            multiply_binary_matrix(
                SPIM_INGEST_INVERSE_COLUMNS[3 - (index % 4)],
                value=inverse_maps[3 - (index % 4)][decrypted[index] ^ SPIM_KEY_MASK[index]],
            )
            for index in range(AES_BLOCK_BYTES)
        )

    def encrypt_session_blocks(self, data: bytes, *, session_key: bytes, initial_value: bytes) -> bytes:
        whole = len(data) - len(data) % AES_BLOCK_BYTES
        return Cipher(algorithms.AES128(session_key), modes.CBC(initial_value)).encryptor().update(data[:whole])

    def build_cpim(self, session_key: bytes, *, plain: bytes, initial_value: bytes, trailing: bytes) -> bytes:
        if len(trailing) < SPIM_TRAILING_END:
            raise ValueError(f"spim trailing {len(trailing)} bytes, need at least {SPIM_TRAILING_END}")
        encrypted = self.encrypt_session_blocks(plain, session_key=session_key, initial_value=initial_value)
        # Single-block CBC with a zero IV is equivalent to ECB without enabling modes.ECB.
        mapped = (
            Cipher(algorithms.AES128(SPIM_SIGNATURE_KEY), modes.CBC(bytes(AES_BLOCK_BYTES)))
            .decryptor()
            .update(trailing[:16])
        )
        seal = hashlib.sha256(encrypted + mapped + CPIM_SEAL_CONSTANT).digest()
        return (
            (5).to_bytes(4, "big")
            + initial_value
            + len(encrypted).to_bytes(4, "big")
            + encrypted
            + seal
            + trailing[16:SPIM_TRAILING_END]
        )

    def decrypt_ptm(self, data: bytes, *, key: bytes, seed: bytes) -> bytes:
        if not data or len(data) % AES_BLOCK_BYTES:
            raise ValueError(f"ptm payload is {len(data)} bytes, not a non-empty multiple of {AES_BLOCK_BYTES}")
        # Single-block CBC with a zero IV unwraps the transport key before CBC-decrypting the PTM payload.
        unwrapped = (
            Cipher(algorithms.AES128(PTM_KEY_UNWRAP_KEY), modes.CBC(bytes(AES_BLOCK_BYTES))).encryptor().update(key)
        )
        return Cipher(algorithms.AES128(unwrapped), modes.CBC(seed)).decryptor().update(data)

    def build_anisette_data(self, device: DeviceIdentity, *, provisioning: DeviceProvisioning) -> AnisetteData:
        now = datetime.now(UTC)
        one_time_password = self.one_time_password.build_one_time_password(
            provisioning.metadata, client_secret=provisioning.client_secret, unix_seconds=int(now.timestamp())
        )
        return AnisetteData(
            one_time_password=base64.b64encode(one_time_password).decode(),
            machine_id=base64.b64encode(provisioning.machine_identifier).decode(),
            routing_info=provisioning.routing_info,
            local_user_uuid=device.local_user_uuid,
            unique_device_id=device.unique_device_id,
            client_time=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            client_info=device.client_info,
        )

    def create_device_identity(self, settings: Settings) -> DeviceIdentity:
        system = f"macOS;{settings.os_version};{settings.os_build}"
        return DeviceIdentity(
            unique_device_id=str(uuid.uuid4()).upper(),
            client_info=f"<{settings.hardware_model}> <{system}> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            local_user_uuid=secrets.token_hex(32).upper(),
        )
