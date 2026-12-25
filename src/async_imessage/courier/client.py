import asyncio
import secrets
import ssl
import tempfile
from collections.abc import Awaitable, Callable
from contextlib import suppress
from pathlib import Path
from urllib.parse import unquote

from pydantic import HttpUrl, Secret

from async_imessage.configuration import HTTP_HEADERS
from async_imessage.courier import codec
from async_imessage.courier.constants import COURIER, PACKED_GRAMMAR
from async_imessage.courier.enums import AckField, ConnectAckField, CourierCommand, FilterTopicsField, SetStateField
from async_imessage.crypto import encode_base64
from async_imessage.errors import CourierError, ProtocolError
from async_imessage.http import load_apple_roots
from async_imessage.registration.identity import PushIdentity
from async_imessage.varint import VARINT, read_varint


class Courier:
    """A live, connected push session."""

    def __init__(
        self, reader: asyncio.StreamReader, *, writer: asyncio.StreamWriter, token: bytes, cache_limit: int
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.decoding_cache = codec.DecodingCache(cache_limit)
        self.token = token
        self.next_id = max(COURIER.minimum_message_id, secrets.randbits(COURIER.message_id_bits))

    async def read_packet(self) -> codec.PackedPacket:
        """The next packet from Apple. After one we cannot read you need a new connection too, because later packets
        may point back at it."""
        try:
            return await read_packet_from_stream(self.reader, cache=self.decoding_cache)
        except (asyncio.IncompleteReadError, OSError, ProtocolError) as error:
            raise CourierError(f"the push connection broke while reading: {error}") from error

    async def read_packet_with_keepalives(
        self, *, interval_seconds: float = COURIER.keepalive_interval_seconds
    ) -> codec.PackedPacket:
        """The next packet from Apple. When nothing comes for a while we send a keepalive, and a second silence means
        the connection is dead. The read goes on meanwhile, so a slow packet stays whole."""
        reading = asyncio.create_task(self.read_packet())
        try:
            arrived, _ = await asyncio.wait({reading}, timeout=interval_seconds)
            if not arrived:
                await self.send_keepalive()
                arrived, _ = await asyncio.wait({reading}, timeout=interval_seconds)
            if not arrived:
                raise CourierError(f"Apple did not answer a keepalive within {interval_seconds} seconds")
            return reading.result()
        finally:
            reading.cancel()

    async def connect(self) -> None:
        """Say who we are. Apple answers with our push token, which it may have changed."""
        await self.send_packet(CourierCommand.CONNECT, attributes=codec.build_connect_attributes(self.token))
        ack = await self.read_packet()
        status = ack.find_field_int(ConnectAckField.STATUS)
        if ack.command != CourierCommand.CONNECT_ACK or status != COURIER.ack_status_ok:
            raise CourierError(f"Apple did not accept the push connection (0x{ack.command:02x}, status {status})")
        if assigned := ack.find_field_bytes(ConnectAckField.TOKEN):
            self.token = assigned
        if not self.token:
            raise CourierError("Apple accepted the connection without giving us a push token")

    async def close(self) -> None:
        self.writer.close()
        with suppress(OSError):
            await self.writer.wait_closed()

    def abort(self) -> None:
        """Drop a broken connection at once: a dead one would not answer a goodbye."""
        self.writer.transport.abort()

    def take_message_id(self) -> int:
        message_id = self.next_id
        # The ids are UInt32: after the last one they start over, and 0 is never used.
        self.next_id = max(COURIER.minimum_message_id, (message_id + 1) % COURIER.message_id_wrap)
        return message_id

    async def send_packet(self, command: CourierCommand, *, attributes: tuple[codec.PackedAttribute, ...]) -> None:
        # On a closed connection each event loop fails in its own way, uvloop with a bare `RuntimeError`.
        if self.writer.is_closing():
            raise CourierError("the push connection is closed")
        self.writer.write(codec.encode_packet(command, attributes=attributes))
        try:
            await self.writer.drain()
        except OSError as error:
            raise CourierError(f"push connection broke while sending: {error}") from error

    async def send_message(self, *, topic: str, payload: bytes) -> None:
        await self.send_packet(
            CourierCommand.MESSAGE,
            attributes=codec.build_notification_attributes(
                topic=topic,
                destination_token=self.token,
                payload=payload,
                message_id=self.take_message_id(),
            ),
        )

    async def acknowledge(self, packet: codec.PackedPacket) -> None:
        """Confirm a notification, so Apple stops redelivering it."""
        await self.send_packet(
            CourierCommand.ACK,
            attributes=(
                (AckField.TOKEN, self.token),
                (AckField.MESSAGE_ID, codec.read_ack_message_id(packet)),
                (AckField.STATUS, COURIER.ack_status_ok),
            ),
        )

    async def send_keepalive(self) -> None:
        await self.send_packet(CourierCommand.KEEPALIVE, attributes=())

    async def send_keepalive_ack(self) -> None:
        await self.send_packet(CourierCommand.KEEPALIVE_ACK, attributes=())

    async def send_subscription(self) -> None:
        """Ask Apple to deliver our messages over this connection."""
        await self.send_packet(
            CourierCommand.SET_STATE,
            attributes=(
                (SetStateField.STATE, COURIER.active_state),
                (SetStateField.MAXIMUM, COURIER.state_maximum),
            ),
        )
        await self.send_topic_filter(())
        await self.send_topic_filter(COURIER.subscribed_topics)

    async def send_topic_filter(self, topics: tuple[str, ...]) -> None:
        await self.send_packet(
            CourierCommand.FILTER_TOPICS,
            attributes=(
                (FilterTopicsField.TOKEN, self.token),
                *((FilterTopicsField.TOPIC_HASH, codec.hash_topic(topic)) for topic in topics),
            ),
        )


type CourierOpener = Callable[[PushIdentity], Awaitable[Courier]]


async def open_courier(push: PushIdentity, *, proxy: Secret[HttpUrl] | None) -> Courier:
    """Connect to Apple with our push certificate. Through a proxy we use port 443, because many proxies admit only 80
    and 443."""
    host = f"{secrets.randbelow(COURIER.host_count) + COURIER.first_host_number}-{COURIER.hostname}"
    port = COURIER.port if proxy is None else COURIER.proxy_port
    context = build_tls_context(push)
    try:
        async with asyncio.timeout(COURIER.handshake_timeout_seconds):
            reader, writer = await open_courier_stream(host=host, port=port, context=context, proxy=proxy)
            try:
                courier = Courier(reader, writer=writer, token=push.token, cache_limit=get_cache_limit(writer))
                await courier.connect()
            except BaseException:
                writer.transport.abort()
                raise
    except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError) as error:
        raise CourierError(f"could not reach Apple's push courier at {host}:{port}: {error!r}") from error
    return courier


async def read_packet_from_stream(reader: asyncio.StreamReader, *, cache: codec.DecodingCache) -> codec.PackedPacket:
    """Read one packet: a command byte, the length of the body, and the body."""
    command, body_length = await reader.readexactly(2)
    if body_length == PACKED_GRAMMAR.extended_length:
        varint = await reader.readexactly(1)
        while varint[-1] & VARINT.continuation_bit and len(varint) < VARINT.maximum_bytes:
            varint += await reader.readexactly(1)
        rest, _ = read_varint(varint, position=0)
        body_length += rest
    if body_length > COURIER.maximum_packet_body_bytes:
        raise ProtocolError(f"a packet of {body_length} bytes is over our limit")
    body = await reader.readexactly(body_length)
    return codec.PackedPacket(command=command, attributes=codec.decode_attributes(body, cache=cache))


async def open_courier_stream(
    *, host: str, port: int, context: ssl.SSLContext, proxy: Secret[HttpUrl] | None
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    if proxy is None:
        return await asyncio.open_connection(host, port, ssl=context, server_hostname=COURIER.hostname)
    address = proxy.get_secret_value()
    proxy_context = ssl.create_default_context() if address.scheme == "https" else None
    reader, writer = await asyncio.open_connection(address.host, address.port, ssl=proxy_context)
    try:
        await open_proxy_tunnel(reader, writer=writer, proxy=address, destination=f"{host}:{port}")
        await writer.start_tls(context, server_hostname=COURIER.hostname)
    except BaseException:
        writer.transport.abort()
        raise
    return reader, writer


async def open_proxy_tunnel(
    reader: asyncio.StreamReader, *, writer: asyncio.StreamWriter, proxy: HttpUrl, destination: str
) -> None:
    """Have the proxy pass on everything we send from here. httpx does this for web requests only."""
    lines = [f"CONNECT {destination} HTTP/1.1", f"{HTTP_HEADERS.host}: {destination}"]
    if proxy.username is not None:
        credentials = encode_base64(f"{unquote(proxy.username)}:{unquote(proxy.password or '')}".encode())
        lines.append(f"{HTTP_HEADERS.proxy_authorization}: {HTTP_HEADERS.basic_scheme}{credentials}")
    writer.write("\r\n".join((*lines, "", "")).encode())
    await writer.drain()
    answer = await reader.readuntil(b"\r\n\r\n")
    match answer.split(maxsplit=2):
        case [_, b"200", *_]:
            return
        case _:
            raise CourierError(f"the proxy would not connect us to {destination}: {answer.splitlines()[0]!r}")


def get_cache_limit(writer: asyncio.StreamWriter) -> int:
    """Apple says how much we must remember by the protocol name it picks."""
    protocol = writer.get_extra_info("ssl_object").selected_alpn_protocol()
    if (limit := COURIER.cache_limits.get(protocol)) is None:
        raise CourierError(f"Apple answered with a push protocol we did not offer: {protocol}")
    return limit


def build_tls_context(push: PushIdentity) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers(COURIER.cipher_list)
    context.set_alpn_protocols(list(COURIER.cache_limits))
    context.load_verify_locations(cadata=load_apple_roots())
    # The library reads a certificate from files only.
    with tempfile.TemporaryDirectory() as directory:
        certificate_path = Path(directory) / "push.pem"
        certificate_path.write_text(push.to_key_pem() + push.to_certificate_pem())
        context.load_cert_chain(certificate_path)
    return context
