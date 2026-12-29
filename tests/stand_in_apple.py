import asyncio
from collections import defaultdict
import gzip
import hashlib
import itertools
import plistlib
import secrets
from typing import Self

from cryptography.hazmat.primitives import serialization
import httpx

from async_imessage.configuration import Settings
from async_imessage.courier.client import Courier
from async_imessage.courier.codec import PackedCodec
from async_imessage.courier.enums import AckField, ConnectAckField, ConnectField, CourierCommand, NotificationField
from async_imessage.courier.models import PackedPacket
from async_imessage.models import AccountState, CertifiedKey, DeviceIdentity, DeviceProvisioning, PushIdentity
from async_imessage.registration.command_signer import SignerCommand
from async_imessage.registration.service import RegistrationService
from tests.certificates import generate_key

type PlistValue = dict[str, PlistValue] | list[PlistValue] | bytes | bool | int | float | str
type PlistDictionary = dict[str, PlistValue]


class StandInApple:
    """In-memory Apple courier stand-in for client integration tests."""

    def __init__(self) -> None:
        self.devices: defaultdict[str, list[PlistDictionary]] = defaultdict(list)
        self.connections: dict[bytes, asyncio.StreamWriter] = {}
        self.unconfirmed: defaultdict[bytes, dict[int, PlistDictionary]] = defaultdict(dict)
        self.message_ids = itertools.count(1)
        self.codec = PackedCodec()

    async def __aenter__(self) -> Self:
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 0)
        return self

    async def __aexit__(self, *_: object) -> None:
        self.server.close()

    async def open_courier(self, push: PushIdentity) -> Courier:
        reader, writer = await asyncio.open_connection(*self.server.sockets[0].getsockname())
        courier = Courier(reader, writer=writer, token=push.token)
        await courier.connect()
        return courier

    def list_device(self, handle: str, *, push_token: bytes, client_data: PlistDictionary, identity: bytes) -> None:
        self.devices[handle].append(
            {
                "push-token": push_token,
                "session-token": b"session",
                "client-data": client_data,
                "kt-loggable-data": identity,
            }
        )

    def deliver(self, push_token: bytes, *, envelope: PlistDictionary) -> None:
        message_id = next(self.message_ids)
        self.unconfirmed[push_token][message_id] = envelope
        self.send_notification(push_token, message_id=message_id, envelope=envelope)

    def send_notification(self, push_token: bytes, *, message_id: int, envelope: PlistDictionary) -> None:
        if (writer := self.connections.get(push_token)) is None:
            return
        madrid_hash = hashlib.sha1(b"com.apple.madrid", usedforsecurity=False).digest()
        attributes: tuple[tuple[int, int | bytes], ...] = (
            (NotificationField.TOPIC_HASH, madrid_hash),
            (NotificationField.DESTINATION_TOKEN, push_token),
            (NotificationField.PAYLOAD, plistlib.dumps(envelope, fmt=plistlib.FMT_BINARY)),
            (NotificationField.MESSAGE_ID, message_id),
        )
        writer.write(self.codec.encode_packet(CourierCommand.MESSAGE, attributes=attributes))

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        codec = PackedCodec()
        courier = Courier(reader, writer=writer, token=b"")
        connect = await codec.read_packet(reader)
        raw_token = courier.find_field(connect, field_id=ConnectField.TOKEN)
        push_token = raw_token if isinstance(raw_token, bytes) and raw_token else secrets.token_bytes(32)
        accepted: tuple[tuple[int, int | bytes], ...] = (
            (ConnectAckField.STATUS, 0),
            (ConnectAckField.TOKEN, push_token),
        )
        writer.write(codec.encode_packet(CourierCommand.CONNECT_ACK, attributes=accepted))
        self.connections[push_token] = writer
        try:
            while True:
                self.handle_packet(courier, packet=await codec.read_packet(reader), push_token=push_token)
        except asyncio.IncompleteReadError, ConnectionError:
            del self.connections[push_token]
            writer.close()

    def handle_packet(self, courier: Courier, *, packet: PackedPacket, push_token: bytes) -> None:
        match packet.command:
            case CourierCommand.SET_STATE:
                for message_id, envelope in self.unconfirmed[push_token].items():
                    self.send_notification(push_token, message_id=message_id, envelope=envelope)
            case CourierCommand.ACK:
                raw_id = courier.find_field(packet, field_id=AckField.MESSAGE_ID)
                message_id = raw_id if isinstance(raw_id, int) else 0
                self.unconfirmed[push_token].pop(message_id, None)
            case CourierCommand.MESSAGE:
                envelope = plistlib.loads(courier.get_field_bytes(packet, field_id=NotificationField.PAYLOAD))
                if envelope["c"] == 96:
                    self.deliver(push_token, envelope=self.answer_lookup(envelope))
                else:
                    self.pass_on(envelope, sender_token=push_token)

    def answer_lookup(self, envelope: PlistDictionary) -> PlistDictionary:
        body = envelope["b"]
        assert isinstance(body, bytes)
        handles = plistlib.loads(gzip.decompress(body))["uris"]
        results = {handle: {"identities": self.devices[handle]} for handle in handles}
        return {"c": 97, "U": envelope["U"], "b": gzip.compress(plistlib.dumps({"status": 0, "results": results}))}

    def pass_on(self, envelope: PlistDictionary, *, sender_token: bytes) -> None:
        entries = envelope["dtl"]
        assert isinstance(entries, list)
        shared = {key: envelope[key] for key in ("c", "U", "sP")}
        for entry in entries:
            assert isinstance(entry, dict)
            push_token = entry["t"]
            assert isinstance(push_token, bytes)
            own = {key: entry[key] for key in ("P", "E", "D") if key in entry}
            self.deliver(push_token, envelope={**shared, **own, "t": sender_token})
        self.deliver(sender_token, envelope={"c": 255, "U": envelope["U"]})


def create_registration_service(apple: StandInApple) -> RegistrationService:
    return RegistrationService(
        Settings(),
        httpx_client=httpx.AsyncClient(transport=httpx.MockTransport(lambda _: httpx.Response(200))),
        courier_opener=apple.open_courier,
        signer=SignerCommand("true"),
    )


def create_account(apple: StandInApple, *, handle: str) -> AccountState:
    registration = create_registration_service(apple)
    push = PushIdentity(certificate_der=b"certificate", key_der=b"key", token=secrets.token_bytes(32))
    key_der = generate_key().private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
    )
    ids = CertifiedKey(key_der=key_der, certificate_der=b"certificate")
    identity = registration.create_ngm_identity()
    account = AccountState(
        handle=handle,
        device=DeviceIdentity(
            unique_device_id="00000000-0000-0000-0000-000000000001",
            client_info="<MacBookPro18,3> <macOS;13.4.1;22F82> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
            local_user_uuid="0" * 64,
        ),
        provisioning=DeviceProvisioning(
            client_secret=b"secret", metadata=b"metadata", machine_identifier=b"machine", routing_info="0"
        ),
        ngm_identity=identity,
        message_identity=registration.create_message_identity(),
        push=push,
        ids=ids,
    )
    apple.list_device(
        handle,
        push_token=push.token,
        client_data={"public-message-ngm-device-prekey-data-key": registration.build_prekey_data(identity)},
        identity=registration.build_key_transparency_data(identity),
    )
    return account
