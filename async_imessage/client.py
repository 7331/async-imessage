import asyncio
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable
import functools
import ssl
from typing import Self
import uuid

import httpx
from pydantic import SecretStr

from async_imessage.configuration import Settings, build_user_agent
from async_imessage.courier.client import Courier, open_courier
from async_imessage.courier.enums import CourierCommand, MadridCommand
from async_imessage.courier.models import Envelope, EnvelopeDevice, PackedPacket
from async_imessage.courier.service import MadridService
from async_imessage.enums import EncryptionMode, ReceiptKind
from async_imessage.models import AccountState, Device, PushIdentity, ReceiptEvent, TextMessage
from async_imessage.request_sender import load_apple_roots, unwrap_proxy
from async_imessage.tetra.models import ConversationParty, TetraSession


def open_httpx_client(
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    proxy: SecretStr | None = None,
    timeout_seconds: float = 30.0,
) -> httpx.AsyncClient:
    """Open an `httpx.AsyncClient` with Apple's bundled root certificates and optional proxy."""
    proxy_url = unwrap_proxy(proxy)
    mounts: dict[str, httpx.AsyncBaseTransport] = {}
    if transport is None:
        apple_roots = load_apple_roots()
        default_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        default_context.load_default_certs()
        default_context.load_verify_locations(cadata=apple_roots)
        transport = httpx.AsyncHTTPTransport(verify=default_context, proxy=proxy_url)

        apple_only = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        apple_only.load_verify_locations(cadata=apple_roots)
        mounts["https://gsa.apple.com"] = httpx.AsyncHTTPTransport(verify=apple_only, proxy=proxy_url)
    client = httpx.AsyncClient(transport=transport, mounts=mounts, trust_env=False, timeout=timeout_seconds)
    client.headers.clear()
    return client


class IMessageClient:
    """Simple async iMessage client over Apple's push socket."""

    def __init__(
        self,
        account: AccountState,
        *,
        proxy: SecretStr | None = None,
        courier_opener: Callable[[PushIdentity], Awaitable[Courier]] | None = None,
        user_agent: str | None = None,
    ) -> None:
        self.courier_opener = courier_opener or functools.partial(open_courier, proxy=proxy)
        self.madrid = MadridService()
        self.handle = account.handle
        self.identity = account.ngm_identity
        self.device_public_key = self.madrid.tetra.public_key_bytes(account.ngm_identity.device_private_key)
        self.push = account.push
        self.ids = account.ids
        self.user_agent = user_agent or build_user_agent(Settings())
        self.courier: Courier | None = None
        self.sessions: dict[bytes, TetraSession] = {}
        self.buffered_packets: deque[PackedPacket] = deque()

    async def __aenter__(self) -> Self:
        await self.connect()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()

    async def connect(self) -> None:
        courier = await self.courier_opener(self.push)
        if courier.token != self.push.token:
            await courier.aclose()
            raise RuntimeError("Apple assigned a new push token; register this device again")
        await courier.subscribe()
        self.courier = courier

    async def aclose(self) -> None:
        if self.courier is not None:
            await self.courier.aclose()
            self.courier = None

    async def lookup_devices(self, handles: list[str], *, timeout_seconds: float = 15.0) -> list[Device]:
        if self.courier is None:
            raise ConnectionError("not connected")
        unique = list(dict.fromkeys(self.madrid.normalize_handle(handle) for handle in handles))
        guid = str(uuid.uuid4()).upper()
        envelope = self.madrid.build_lookup_envelope(
            unique,
            guid=guid,
            push_token=self.courier.token,
            signer=self.ids,
            self_handle=self.handle,
            user_agent=self.user_agent,
        )
        await self.courier.send_message(topic="com.apple.madrid", payload=envelope)
        async with asyncio.timeout(timeout_seconds):
            while True:
                packet = await self.courier.read_packet()
                if packet.command == CourierCommand.KEEPALIVE:
                    await self.courier.send_packet(CourierCommand.KEEPALIVE_ACK, attributes=())
                    continue
                if packet.command != CourierCommand.MESSAGE:
                    continue
                parsed = self.madrid.parse_envelope(self.courier, packet=packet)
                if (
                    parsed is not None
                    and parsed.command == MadridCommand.ID_QUERY_REPLY
                    and parsed.message_guid in (guid, uuid.UUID(guid).bytes)
                ):
                    await self.courier.acknowledge(packet)
                    return self.madrid.parse_lookup_reply(parsed)
                self.buffered_packets.append(packet)

    async def send_text(self, text: str, *, handles: list[str], subject: str | None = None) -> str:
        if self.courier is None:
            raise ConnectionError("not connected")
        normalized = [self.madrid.normalize_handle(handle) for handle in handles]
        devices = await self.lookup_devices([*normalized, self.handle])
        for handle in normalized:
            of_handle = [device for device in devices if device.handle == handle]
            if not of_handle or any(device.prekey_bundle is None for device in of_handle):
                raise ValueError(f"{handle} has a device that does not support PQ3")
        guid = str(uuid.uuid4()).upper()
        ordered = [*sorted({handle for handle in normalized if handle != self.handle}), self.handle]
        payload = self.madrid.build_text_payload(text=text, handles=ordered, guid=guid, subject=subject)
        sealed = [
            EnvelopeDevice(
                handle=device.handle,
                push_token=device.push_token,
                session_token=device.session_token,
                payload=sealed_payload,
                encryption_mode=EncryptionMode.PAIR_TETRA,
                receipt_requested=True,
            )
            for device in devices
            if device.push_token != self.courier.token
            and (sealed_payload := self.seal_to_device(device, payload=payload)) is not None
        ]
        if not sealed:
            raise ValueError("no other devices to deliver this message to")
        envelope = self.madrid.build_message_envelope(
            MadridCommand.MESSAGE,
            guid=guid,
            message_id=self.courier.take_message_id(),
            sender=self.handle,
            user_agent=self.user_agent,
            devices=sealed,
            encryption_mode=EncryptionMode.PAIR_TETRA,
        )
        await self.courier.send_message(topic="com.apple.madrid", payload=envelope)
        return guid

    async def send_receipt(self, kind: ReceiptKind, *, message_guid: str, sender: str) -> None:
        if self.courier is None:
            raise ConnectionError("not connected")
        devices = await self.lookup_devices([sender])
        addressees = [
            EnvelopeDevice(
                handle=device.handle,
                push_token=device.push_token,
                session_token=device.session_token,
                payload=None,
                encryption_mode=EncryptionMode.PAIR,
                receipt_requested=False,
            )
            for device in devices
            if device.push_token != self.courier.token
        ]
        if not addressees:
            return
        envelope = self.madrid.build_message_envelope(
            MadridCommand(kind),
            guid=message_guid,
            message_id=self.courier.take_message_id(),
            sender=self.handle,
            user_agent=self.user_agent,
            devices=addressees,
            encryption_mode=None,
        )
        await self.courier.send_message(topic="com.apple.madrid", payload=envelope)

    async def receive(self) -> AsyncIterator[TextMessage | ReceiptEvent]:
        if self.courier is None:
            raise ConnectionError("not connected")
        receipt_kinds = {
            int(MadridCommand.DELIVERED): ReceiptKind.DELIVERED,
            int(MadridCommand.READ): ReceiptKind.READ,
            int(MadridCommand.PLAYED): ReceiptKind.READ,
            int(MadridCommand.SAVED): ReceiptKind.READ,
        }
        while True:
            packet = self.buffered_packets.popleft() if self.buffered_packets else await self.courier.read_packet()
            if packet.command == CourierCommand.KEEPALIVE:
                await self.courier.send_packet(CourierCommand.KEEPALIVE_ACK, attributes=())
                continue
            if packet.command != CourierCommand.MESSAGE:
                continue
            await self.courier.acknowledge(packet)
            if (envelope := self.madrid.parse_envelope(self.courier, packet=packet)) is None:
                continue
            if envelope.command == MadridCommand.MESSAGE:
                if (message := await self.open_envelope(envelope)) is not None:
                    yield message
            elif (kind := receipt_kinds.get(envelope.command)) is not None:
                match envelope.message_guid:
                    case bytes() as raw:
                        guid: str | None = str(uuid.UUID(bytes=raw)).upper()
                    case other:
                        guid = other
                yield ReceiptEvent(
                    kind=kind,
                    message_guid=guid,
                    sender=envelope.sender,
                    timestamp_nanoseconds=envelope.timestamp_nanoseconds,
                )

    async def open_envelope(self, envelope: Envelope) -> TextMessage | None:
        if envelope.encryption_mode not in (EncryptionMode.PAIR_TETRA, EncryptionMode.TETRA):
            return None
        if not envelope.payload or not envelope.sender or not envelope.sender_token:
            raise ValueError("encrypted message arrived without payload or sender")
        devices = await self.lookup_devices([envelope.sender])
        sender = next((device for device in devices if device.push_token == envelope.sender_token), None)
        if sender is None or sender.prekey_bundle is None:
            raise ValueError(f"Apple does not list a PQ3 device for {envelope.sender}")
        message = self.madrid.tetra.parse_message(envelope.payload)
        authenticated_data = (b"com.apple.madrid", b"")
        existing = self.sessions.get(sender.push_token)
        if existing is None or self.madrid.tetra.starts_new_session(message, session=existing):
            us, them = self.build_parties(
                sender.handle,
                push_token=sender.push_token,
                device_public_key=sender.prekey_bundle.device_public_key,
            )
            session = self.madrid.tetra.accept_session(message, identity=self.identity, us=us, them=them)
        else:
            session = existing
        plaintext = self.madrid.tetra.open_message(
            session, message=message, accepted_authenticated_data=authenticated_data
        )
        self.sessions[sender.push_token] = session
        return self.madrid.parse_text_message(
            plaintext, sender=envelope.sender, timestamp_nanoseconds=envelope.timestamp_nanoseconds
        )

    def seal_to_device(self, device: Device, *, payload: bytes) -> bytes | None:
        """The payload only `device` can open, or nothing when it does not support PQ3."""
        if (bundle := device.prekey_bundle) is None:
            return None
        us, them = self.build_parties(
            device.handle, push_token=device.push_token, device_public_key=bundle.device_public_key
        )
        session = self.sessions.get(device.push_token)
        if session is None or session.prekey_hash not in (b"", bundle.prekey_hash):
            session = self.madrid.tetra.start_session(bundle, us=us, them=them)
            self.sessions[device.push_token] = session
        sealed = self.madrid.tetra.seal_message(
            session,
            plaintext=payload,
            device_private_key=self.identity.device_private_key,
            authenticated_data=b"com.apple.madrid",
        )
        return self.madrid.tetra.encode_message(sealed)

    def build_parties(
        self, handle: str, *, push_token: bytes, device_public_key: bytes
    ) -> tuple[ConversationParty, ConversationParty]:
        if self.courier is None:
            raise ConnectionError("not connected")
        us = ConversationParty(
            handle=self.handle, push_token=self.courier.token, device_public_key=self.device_public_key
        )
        them = ConversationParty(handle=handle, push_token=push_token, device_public_key=device_public_key)
        return us, them
