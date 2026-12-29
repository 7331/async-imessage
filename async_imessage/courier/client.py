import asyncio
from collections.abc import Sequence
from contextlib import suppress
import hashlib
from pathlib import Path
import secrets
import ssl
import tempfile
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from python_socks import ProxyError
from python_socks.async_.asyncio import Proxy

from async_imessage.courier.codec import PackedCodec
from async_imessage.courier.enums import AckField, ConnectAckField, ConnectField, CourierCommand, NotificationField
from async_imessage.courier.models import PackedPacket
from async_imessage.models import PushIdentity
from async_imessage.request_sender import load_apple_roots


class Courier:
    """A live APNs TLS push socket to Apple."""

    def __init__(
        self, reader: asyncio.StreamReader, *, writer: asyncio.StreamWriter, token: bytes, cache_limit: int = 256
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.codec = PackedCodec(cache_limit)
        self.token = token
        self.next_id = secrets.randbelow(0x7FFF_FFFF) + 1

    async def read_packet(self) -> PackedPacket:
        return await self.codec.read_packet(self.reader)

    async def connect(self) -> None:
        known_token: tuple[tuple[int, int | bytes], ...] = ((ConnectField.TOKEN, self.token),) if self.token else ()
        attributes: tuple[tuple[int, int | bytes], ...] = (
            *known_token,
            (ConnectField.STATE, 1),
            (ConnectField.FLAGS, 65),
            (ConnectField.PROTOCOL_VERSION, 9),
        )
        await self.send_packet(CourierCommand.CONNECT, attributes=attributes)
        ack = await self.read_packet()
        status = self.find_field(ack, field_id=ConnectAckField.STATUS)
        if ack.command != CourierCommand.CONNECT_ACK or status not in (0, b"\x00"):
            raise ConnectionError(f"Apple rejected push connection (0x{ack.command:02x}, status {status!r})")
        match self.find_field(ack, field_id=ConnectAckField.TOKEN):
            case bytes() as assigned if assigned:
                self.token = assigned
        if not self.token:
            raise ConnectionError("Apple accepted push connection without assigning a push token")

    async def aclose(self) -> None:
        self.writer.close()
        with suppress(OSError):
            await self.writer.wait_closed()

    def take_message_id(self) -> int:
        message_id = self.next_id
        self.next_id = (message_id % 0xFFFF_FFFF) + 1
        return message_id

    async def send_packet(self, command: CourierCommand, *, attributes: Sequence[tuple[int, int | bytes]]) -> None:
        self.writer.write(self.codec.encode_packet(command, attributes=attributes))
        await self.writer.drain()

    async def send_message(self, *, topic: str, payload: bytes) -> None:
        await self.send_packet(
            CourierCommand.MESSAGE,
            attributes=(
                (NotificationField.TOPIC_HASH, hashlib.sha1(topic.encode(), usedforsecurity=False).digest()),
                (NotificationField.DESTINATION_TOKEN, self.token),
                (NotificationField.PAYLOAD, payload),
                (NotificationField.MESSAGE_ID, self.take_message_id()),
            ),
        )

    async def acknowledge(self, packet: PackedPacket) -> None:
        match self.find_field(packet, field_id=NotificationField.MESSAGE_ID):
            case bytes() as value:
                message_id = int.from_bytes(value[-4:], "big")
            case int() as value:
                message_id = value % 0x1_0000_0000
            case _:
                raise ValueError(f"packet 0x{packet.command:02x} has no message ID to acknowledge")
        await self.send_packet(
            CourierCommand.ACK,
            attributes=((AckField.TOKEN, self.token), (AckField.MESSAGE_ID, message_id), (AckField.STATUS, 0)),
        )

    async def subscribe(self) -> None:
        topics = ("com.apple.private.alloy.sms", "com.apple.madrid", "com.apple.private.ids")
        await self.send_packet(CourierCommand.SET_STATE, attributes=((1, 1), (2, 0x7FFFFFFF)))
        await self.send_packet(CourierCommand.FILTER_TOPICS, attributes=((1, self.token),))
        await self.send_packet(
            CourierCommand.FILTER_TOPICS,
            attributes=(
                (1, self.token),
                *((2, hashlib.sha1(topic.encode(), usedforsecurity=False).digest()) for topic in topics),
            ),
        )

    def find_field(self, packet: PackedPacket, *, field_id: int) -> object:
        return next((value for key, value in packet.attributes if key in (field_id, bytes([field_id]))), None)

    def get_field_bytes(self, packet: PackedPacket, *, field_id: int) -> bytes:
        match self.find_field(packet, field_id=field_id):
            case bytes() as value:
                return value
            case _:
                raise TypeError(f"packet 0x{packet.command:02x} field {field_id} is not bytes")


async def open_courier(push: PushIdentity, *, proxy: str | None = None, timeout_seconds: float = 30.0) -> Courier:
    """Connect to Apple's push courier over TLS, optionally tunneling through an HTTP or SOCKS proxy."""
    if proxy is not None and not proxy.strip():
        raise ValueError("proxy URL must not be empty")
    alpn_cache_limits = {
        "apns-pack-v1": 256,
        "apns-pack-v1:4096:4096": 4096,
        "apns-pack-v1:256:256": 256,
        "apns-pack-v1:1024:1024": 1024,
        "apns-pack-v1:512:512": 512,
    }
    apple_roots = load_apple_roots()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers("DEFAULT:@SECLEVEL=1")
    context.set_alpn_protocols(list(alpn_cache_limits))
    context.load_verify_locations(cadata=apple_roots)
    key_pem = (
        serialization.load_der_private_key(push.key_der, password=None)
        .private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        )
        .decode()
    )
    certificate_pem = ssl.DER_cert_to_PEM_cert(push.certificate_der)
    with tempfile.TemporaryDirectory() as directory:
        certificate_path = Path(directory) / "push.pem"
        certificate_path.write_text(key_pem + certificate_pem)
        context.load_cert_chain(certificate_path)

    host = f"{secrets.randbelow(50) + 1}-courier.push.apple.com"
    async with asyncio.timeout(timeout_seconds):
        if proxy is None:
            reader, writer = await asyncio.open_connection(
                host, 5223, ssl=context, server_hostname="courier.push.apple.com"
            )
        else:
            try:
                sock = await Proxy.from_url(proxy).connect(dest_host=host, dest_port=443)
            except ProxyError as error:
                message = strip_proxy_credentials(str(error), proxy_url=proxy)
                raise ProxyError(message, error.error_code) from None
            except ValueError as error:
                raise ValueError(strip_proxy_credentials(str(error), proxy_url=proxy)) from None
            reader, writer = await asyncio.open_connection(
                sock=sock, ssl=context, server_hostname="courier.push.apple.com"
            )
        protocol = writer.get_extra_info("ssl_object").selected_alpn_protocol()
        courier = Courier(reader, writer=writer, token=push.token, cache_limit=alpn_cache_limits.get(protocol, 256))
        await courier.connect()
    return courier


def strip_proxy_credentials(message: str, *, proxy_url: str) -> str:
    parsed = urlsplit(proxy_url)
    cleaned = message.replace(proxy_url, "<proxy>")
    for secret in (parsed.username, parsed.password):
        if secret:
            cleaned = cleaned.replace(secret, "<redacted>")
    return cleaned
