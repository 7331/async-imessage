import hmac
import plistlib
from collections.abc import Callable, Sequence
from http import HTTPMethod

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from async_imessage.certificates import get_rsa_key, verify_certificate_chain
from async_imessage.configuration import HTTP_HEADERS, Settings
from async_imessage.crypto import encrypt_oaep_sha1
from async_imessage.errors import ProtocolError
from async_imessage.http import AppleHTTPS, parse_model, prepend_accept_header, read_plist_reply
from async_imessage.validation.cipher import (
    build_request_round_keys,
    build_session_round_keys,
    decrypt_cbc,
    encrypt_cbc,
    load_nac_tables,
    read_table,
    scramble_body,
    sign_validation_body,
)
from async_imessage.validation.constants import NAC, NAC_HARDWARE, NACHardware
from async_imessage.validation.models import (
    NACRequestSecrets,
    NACSession,
    SessionInfoReply,
    ValidationCertificateReply,
)


def parse_certificate_chain(blob: bytes) -> list[x509.Certificate]:
    """Apple sends its certificates in one blob, each behind its length, and the one we encrypt to last."""
    certificates: list[x509.Certificate] = []
    position = NAC.chain_header_bytes
    length_bytes = NAC.chain_first_length_bytes
    while position < len(blob):
        start = position + length_bytes
        end = start + int.from_bytes(blob[position:start], "big")
        certificates.append(x509.load_der_x509_certificate(blob[start:end]))
        position, length_bytes = end, NAC.chain_length_bytes
    return certificates


def draw_request_secrets(draw_bytes: Callable[[int], bytes]) -> NACRequestSecrets:
    return NACRequestSecrets(
        outer_key=draw_bytes(NAC.key_bytes),
        hmac_key=draw_bytes(NAC.hmac_key_bytes),
        inner_key=draw_bytes(NAC.key_bytes),
        slot=draw_bytes(NAC.request_slot_bytes),
    )


def seal_inner_key(secrets: NACRequestSecrets) -> bytes:
    request = load_nac_tables().request
    field_map = read_table(request, at=NAC.request_field_map_at)
    plaintext = (NAC.request_field_prefix + secrets.inner_key).ljust(NAC.request_field_bytes, b"\x00")
    encrypted = encrypt_cbc(
        plaintext.translate(read_table(request, at=NAC.request_payload_map_at)),
        initial_value=bytes(field_map.index(byte) for byte in secrets.slot),
        round_keys=build_request_round_keys(secrets.outer_key),
    )
    return encrypted.translate(field_map)


def build_session_info_request(public_key: rsa.RSAPublicKey, *, secrets: NACRequestSecrets) -> bytes:
    """The inner key sealed with the outer key, and the outer key encrypted for Apple."""
    wrapped = encrypt_oaep_sha1(public_key, data=secrets.outer_key + secrets.hmac_key)
    field = seal_inner_key(secrets)
    return b"".join(
        (
            NAC.request_header,
            wrapped,
            secrets.slot,
            encode_length(len(field)),
            field,
            hmac.digest(secrets.hmac_key, field, NAC.hmac_algorithm),
        )
    )


def open_session_info(session_info: bytes, *, inner_key: bytes) -> NACSession:
    body_at = NAC.session_info_length_at + NAC.length_prefix_bytes
    certificate_at = body_at + int.from_bytes(session_info[NAC.session_info_length_at : body_at], "big")
    signed_at = NAC.established_body_at
    signed_end = signed_at + NAC.validation_body_bytes
    if certificate_at < body_at + signed_end or len(session_info) < certificate_at + NAC.server_certificate_bytes:
        raise ProtocolError(f"Apple's session-info is cut short: {len(session_info)} bytes")
    request = load_nac_tables().request
    key_map = read_table(request, at=NAC.establishment_key_map_at)
    initial_value_at = NAC.session_info_initial_value_at
    opened = decrypt_cbc(
        session_info[body_at:certificate_at].translate(key_map),
        initial_value=session_info[initial_value_at : initial_value_at + NAC.key_bytes].translate(key_map),
        round_keys=build_session_round_keys(
            inner_key.translate(read_table(request, at=NAC.establishment_key_sbox_at)),
        ),
    )
    payload = opened.translate(read_table(request, at=NAC.establishment_answer_map_at))
    return NACSession(
        body=payload[signed_at:signed_end],
        server_certificate=session_info[certificate_at : certificate_at + NAC.server_certificate_bytes],
    )


def serialize_hardware(hardware: NACHardware, *, os_build: str) -> bytes:
    """The Mac the stamp describes, every value behind its length."""
    return b"".join(
        (
            encode_hardware_text(hardware.product_name),
            hardware.mac_address,
            encode_hardware_text(hardware.platform_serial),
            encode_hardware_text(hardware.platform_uuid),
            encode_hardware_text(hardware.root_disk_uuid),
            encode_hardware_text(hardware.board_id),
            encode_hardware_text(os_build),
            NAC.hardware_separator,
            encode_hardware_value(hardware.serial_number_encrypted),
            encode_hardware_value(hardware.platform_uuid_encrypted),
            encode_hardware_value(hardware.root_disk_uuid_encrypted),
            encode_hardware_value(hardware.rom),
            encode_hardware_value(hardware.rom_encrypted),
            encode_hardware_value(hardware.main_logic_board.encode()),
            encode_hardware_value(hardware.main_logic_board_encrypted),
        )
    )


def encode_hardware_text(text: str) -> bytes:
    return encode_hardware_value(text.encode() + b"\x00")


def encode_hardware_value(value: bytes) -> bytes:
    return bytes([len(value)]) + value


def encode_length(length: int) -> bytes:
    return length.to_bytes(NAC.length_prefix_bytes, "big")


def build_stamp(session: NACSession, *, hardware: bytes, draw_bytes: Callable[[int], bytes]) -> bytes:
    """The hardware, scrambled, with Apple's certificate, and a signature over both."""
    scrambled = scramble_body(hardware, random_padding=draw_bytes(NAC.hardware_maximum_bytes - len(hardware)))
    blob = b"".join(
        (
            bytes([NAC.blob_version]),
            encode_length(NAC.scrambled_marker),
            encode_length(len(scrambled)),
            scrambled,
            len(session.server_certificate).to_bytes(NAC.certificate_length_bytes, "big"),
            session.server_certificate,
        )
    )
    random = draw_bytes(NAC.random_bytes)
    signature = sign_validation_body(session.body, random=random, blob=blob)
    return bytes([NAC.stamp_version]) + random + signature + encode_length(len(blob)) + blob


class NACProvider:
    """Makes the stamp that says a registration comes from a Mac. It always describes the same Mac, never the machine
    you run on."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: AppleHTTPS,
        trusted_roots: Sequence[x509.Certificate],
        draw_bytes: Callable[[int], bytes],
    ) -> None:
        self.transport = transport
        self.trusted_roots = trusted_roots
        self.draw_bytes = draw_bytes
        self.hardware = serialize_hardware(NAC_HARDWARE, os_build=settings.os_build)

    async def generate_validation_data(self) -> bytes:
        public_key = await self.fetch_public_key()
        secrets = draw_request_secrets(self.draw_bytes)
        session_info = await self.exchange_session_info(build_session_info_request(public_key, secrets=secrets))
        session = open_session_info(session_info, inner_key=secrets.inner_key)
        return build_stamp(session, hardware=self.hardware, draw_bytes=self.draw_bytes)

    async def fetch_public_key(self) -> rsa.RSAPublicKey:
        reply = await self.transport.exchange(
            HTTPMethod.GET,
            url=NAC.certificate_url,
            headers=prepend_accept_header([(HTTP_HEADERS.user_agent, NAC.user_agent)]),
            body=None,
        )
        what = "the validation certificate answer"
        document = parse_model(read_plist_reply(reply, what=what), model_class=ValidationCertificateReply, what=what)
        certificates = parse_certificate_chain(document.certificate_chain)
        # This comes over plain HTTP, so we check whose it is. We skip the dates: Apple's own chain ran out in 2019 and
        # is still in use.
        verify_certificate_chain(certificates, roots=self.trusted_roots)
        return get_rsa_key(certificates[-1])

    async def exchange_session_info(self, request: bytes) -> bytes:
        reply = await self.transport.exchange(
            HTTPMethod.POST,
            url=NAC.initialize_validation_url,
            headers=prepend_accept_header(
                [
                    (HTTP_HEADERS.content_type, NAC.plist_content_type),
                    (HTTP_HEADERS.user_agent, NAC.user_agent),
                ]
            ),
            body=plistlib.dumps({NAC.keys.session_info_request: request}),
        )
        what = "the initializeValidation answer"
        document = parse_model(read_plist_reply(reply, what=what), model_class=SessionInfoReply, what=what)
        if document.session_info is None or document.status not in (None, NAC.success_status):
            raise ProtocolError(f"initializeValidation rejected with status {document.status}")
        return document.session_info
