import asyncio
import gzip
import itertools
import plistlib
import secrets
from collections import defaultdict
from pathlib import Path
from typing import Self

from async_imessage.configuration import SETUP_FILES, Settings
from async_imessage.courier.client import Courier, read_packet_from_stream
from async_imessage.courier.codec import (
    DecodingCache,
    PackedAttribute,
    PackedPacket,
    build_notification_attributes,
    encode_packet,
)
from async_imessage.courier.constants import COURIER
from async_imessage.courier.enums import AckField, ConnectAckField, ConnectField, CourierCommand, NotificationField
from async_imessage.http import PlistDictionary, parse_plist_dictionary
from async_imessage.registration.certificates import encode_pkcs1_der
from async_imessage.registration.identity import (
    IDSIdentity,
    PushIdentity,
    Registration,
    load_or_create_ngm_identity,
)
from async_imessage.state_files import write_model
from tests.certificates import generate_key

CACHE_LIMIT = 256
ACCEPTED = 0
KEYS_CHANGED = 5032


class StandInApple:
    """Apple between our clients: it lists their devices, passes their messages on, and delivers again what a client
    did not confirm."""

    def __init__(self) -> None:
        self.devices: defaultdict[str, list[PlistDictionary]] = defaultdict(list)
        self.connections: dict[bytes, asyncio.StreamWriter] = {}
        self.unconfirmed: defaultdict[bytes, dict[int, PlistDictionary]] = defaultdict(dict)
        self.message_ids = itertools.count(1)
        # What Apple says to each of the next texts. After that it accepts them.
        self.statuses: list[tuple[int, ...]] = []
        # While this is a list, messages wait in it until the test delivers them.
        self.held: list[tuple[bytes, PlistDictionary]] | None = None

    async def __aenter__(self) -> Self:
        self.server = await asyncio.start_server(self.serve, "127.0.0.1", 0)
        return self

    async def __aexit__(self, *_: object) -> None:
        self.server.close()

    async def open_courier(self, push: PushIdentity) -> Courier:
        reader, writer = await asyncio.open_connection(*self.server.sockets[0].getsockname())
        courier = Courier(reader, writer=writer, token=push.token, cache_limit=CACHE_LIMIT)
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
        attributes = build_notification_attributes(
            topic=COURIER.topic_madrid,
            destination_token=push_token,
            payload=plistlib.dumps(envelope, fmt=plistlib.FMT_BINARY),
            message_id=message_id,
        )
        writer.write(encode_packet(CourierCommand.MESSAGE, attributes=attributes))

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        cache = DecodingCache(CACHE_LIMIT)
        connect = await read_packet_from_stream(reader, cache=cache)
        push_token = connect.find_field_bytes(ConnectField.TOKEN) or secrets.token_bytes(32)
        accepted: tuple[PackedAttribute, ...] = (
            (ConnectAckField.STATUS, ACCEPTED),
            (ConnectAckField.TOKEN, push_token),
        )
        writer.write(encode_packet(CourierCommand.CONNECT_ACK, attributes=accepted))
        self.connections[push_token] = writer
        try:
            while True:
                self.handle_packet(await read_packet_from_stream(reader, cache=cache), push_token=push_token)
        except asyncio.IncompleteReadError, ConnectionError:
            del self.connections[push_token]
            writer.close()

    def handle_packet(self, packet: PackedPacket, *, push_token: bytes) -> None:
        match packet.command:
            case CourierCommand.SET_STATE:
                for message_id, envelope in self.unconfirmed[push_token].items():
                    self.send_notification(push_token, message_id=message_id, envelope=envelope)
            case CourierCommand.ACK:
                self.unconfirmed[push_token].pop(packet.find_field_int(AckField.MESSAGE_ID) or 0, None)
            case CourierCommand.MESSAGE:
                envelope = parse_plist_dictionary(packet.get_field_bytes(NotificationField.PAYLOAD), what="a message")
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
        statuses = self.statuses.pop(0) if envelope["c"] == 100 and self.statuses else (ACCEPTED,)
        entries = envelope["dtl"]
        assert isinstance(entries, list)
        shared = {key: envelope[key] for key in ("c", "U", "sP")}
        for entry in entries if ACCEPTED in statuses else []:
            assert isinstance(entry, dict)
            push_token = entry["t"]
            assert isinstance(push_token, bytes)
            own = {key: entry[key] for key in ("P", "E", "D") if key in entry}
            copy: PlistDictionary = {**shared, **own, "t": sender_token}
            if self.held is None:
                self.deliver(push_token, envelope=copy)
            else:
                self.held.append((push_token, copy))
        for status in statuses:
            answer: PlistDictionary = {"c": 255, "U": envelope["U"]}
            self.deliver(sender_token, envelope=answer if status == ACCEPTED else {**answer, "s": status})


def create_account(apple: StandInApple, *, directory: Path, handle: str) -> Settings:
    """A state folder as a sign-up leaves it, for a device Apple lists."""
    push = PushIdentity(certificate_der=b"certificate", key_der=b"key", token=secrets.token_bytes(32))
    write_model(directory / SETUP_FILES.push_identity, model=push)
    ids = IDSIdentity(key_der=encode_pkcs1_der(generate_key()), certificate_der=b"certificate")
    write_model(directory / SETUP_FILES.registration, model=Registration(handle=handle, ids=ids))
    identity = load_or_create_ngm_identity(directory)
    apple.list_device(
        handle,
        push_token=push.token,
        client_data={"public-message-ngm-device-prekey-data-key": identity.build_prekey_data()},
        identity=identity.build_key_transparency_data(),
    )
    return Settings(state_directory=directory)
