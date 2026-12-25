import asyncio
import functools
from collections import deque
from collections.abc import AsyncIterator, Coroutine
from contextlib import suppress
from typing import IO, Self

import structlog
from pydantic import Field

from async_imessage.configuration import STATE_FILE, Settings
from async_imessage.courier import codec, lookup, messages
from async_imessage.courier.client import Courier, CourierOpener
from async_imessage.courier.client import open_courier as connect_to_courier
from async_imessage.courier.constants import COURIER, ID_QUERY, MADRID
from async_imessage.courier.enums import AckField, CourierCommand, MadridCommand, NotificationField
from async_imessage.courier.messages import EnvelopeDevice
from async_imessage.enums import EncryptionMode, ReceiptKind, UnsupportedReason
from async_imessage.errors import (
    AnswerTimeoutError,
    CourierError,
    EncryptionError,
    IMessageError,
    ProtocolError,
    UnsupportedDeviceError,
)
from async_imessage.models import (
    DeliveryErrorEvent,
    Device,
    IMessageModel,
    KeyMismatchEvent,
    ReceiptEvent,
    ReceivedEvent,
    RegistrationRefreshEvent,
    SendConfirmEvent,
    TetraPrekeyBundle,
    UnsupportedEvent,
)
from async_imessage.registration.identity import load_setup_state
from async_imessage.tetra.session import (
    ConversationParty,
    TetraMessage,
    TetraSessions,
    accept_session,
    parse_tetra_message,
    start_session,
)
from async_imessage.tetra.store import StateStore, StoredState

logger = structlog.get_logger(__name__)


class SentText(IMessageModel):
    """A text we may have to send once more, because a device's keys turn out to have changed."""

    payload: bytes = Field(repr=False)
    handles: tuple[str, ...]
    devices: tuple[Device, ...]


class Notification(IMessageModel):
    """Something Apple delivered, with its envelope when it is about iMessage."""

    packet: codec.PackedPacket
    envelope: messages.Envelope | None


class IMessageClient:
    """A connection to iMessage as the device you registered."""

    def __init__(self, settings: Settings, *, open_courier: CourierOpener | None = None) -> None:
        self.settings = settings
        self.open_courier = open_courier or functools.partial(connect_to_courier, proxy=settings.proxy)
        self.setup = load_setup_state(settings.state_directory)
        self.store = StateStore(settings.state_directory)
        self.courier: Courier | None = None
        self.lock: IO[str] | None = None
        self.events: asyncio.Queue[ReceivedEvent] = asyncio.Queue()
        self.failure: Exception | None = None
        self.pending_queries: dict[str, asyncio.Future[list[Device]]] = {}
        self.confirmations: dict[str, asyncio.Future[int]] = {}
        self.devices: dict[str, tuple[Device, ...]] = {}
        self.sessions: dict[bytes, TetraSessions] = {}
        self.delivered_guids: deque[str] = deque(maxlen=STATE_FILE.maximum_delivered_guids)
        self.sent_texts: dict[str, SentText] = {}
        self.incoming: asyncio.Queue[Notification] = asyncio.Queue()
        self.tasks: set[asyncio.Task[None]] = set()

    @property
    def connection(self) -> Courier:
        if self.courier is None:
            raise CourierError("there is no connection to Apple right now") from self.failure
        return self.courier

    async def __aenter__(self) -> Self:
        await self.connect()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def connect(self) -> None:
        """Lock the state folder, read what the last run saved, connect to Apple, and start reading."""
        self.lock = self.store.acquire_lock()
        self.events = asyncio.Queue()
        self.incoming = asyncio.Queue()
        self.failure = None
        try:
            self.load_state()
            await self.connect_courier()
        except BaseException:
            self.release_lock()
            raise
        self.start_task(self.read_packets())
        self.start_task(self.deliver_notifications())

    async def close(self) -> None:
        """Stop reading and disconnect."""
        for task in self.tasks:
            task.cancel()
        if self.tasks:
            await asyncio.wait(self.tasks)
        try:
            if self.courier is not None:
                await self.courier.close()
                self.courier = None
        finally:
            self.release_lock()

    def start_task(self, work: Coroutine[None, None, None]) -> None:
        task = asyncio.create_task(work)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    @property
    def handle(self) -> str:
        """The email address or phone number others reach you at, as Apple writes it: `mailto:…` or `tel:…`."""
        return self.setup.handle

    async def send_text(
        self,
        text: str,
        *,
        handles: list[str],
        subject: str | None = None,
        wait_for_confirmation_seconds: float | None = MADRID.confirmation_timeout_seconds,
    ) -> str:
        """Send a text and return its GUID. We wait a few seconds for Apple to confirm it, unless you say `None`. When a
        contact's keys turn out to have changed, we look them up and send the text once more."""
        handles = [messages.normalize_handle(handle) for handle in handles]
        devices = await self.fetch_devices([*handles, self.setup.handle])
        lookup.require_pq3(devices, handles=handles)
        guid = messages.generate_message_guid()
        payload = messages.build_text_message_payload(
            text=text,
            handles=messages.arrange_handles(handles, self_handle=self.setup.handle),
            guid=guid,
            subject=subject,
        )
        sent = SentText(payload=payload, handles=tuple(handles), devices=tuple(devices))
        self.remember_sent(guid, sent=sent)
        if wait_for_confirmation_seconds is None:
            await self.send_encrypted(guid, payload=payload, devices=devices)
            return guid
        status = await self.send_and_wait(
            guid, payload=payload, devices=devices, timeout_seconds=wait_for_confirmation_seconds
        )
        if status == MADRID.stale_key_status:
            refreshed = await self.renew_devices(sent)
            status = await self.send_and_wait(
                guid, payload=payload, devices=refreshed, timeout_seconds=wait_for_confirmation_seconds
            )
        if status != COURIER.ack_status_ok:
            raise ProtocolError(f"Apple rejected the message with status {status}")
        return guid

    def remember_sent(self, guid: str, *, sent: SentText) -> None:
        self.sent_texts[guid] = sent
        if len(self.sent_texts) > MADRID.remembered_texts:
            del self.sent_texts[next(iter(self.sent_texts))]

    async def renew_devices(self, sent: SentText) -> list[Device]:
        """The devices a text goes to, asked of Apple again, with every session we had with them dropped."""
        for device in sent.devices:
            self.sessions.pop(device.push_token, None)
        renewed = await self.refresh_devices([*sent.handles, self.setup.handle])
        lookup.require_pq3(renewed, handles=list(sent.handles))
        return renewed

    async def send_again(self, guid: str, *, sent: SentText) -> None:
        """Send a text once more under its GUID, so a device that has it already does not show it twice."""
        try:
            await self.send_encrypted(guid, payload=sent.payload, devices=await self.renew_devices(sent))
        except (IMessageError, ValueError) as error:
            logger.exception("could not send a text again")
            self.events.put_nowait(
                DeliveryErrorEvent(
                    message_guid=guid, status=MADRID.stale_key_status, error=str(error), sender_token=None
                )
            )

    async def send_receipt(self, kind: ReceiptKind, *, message_guid: str, sender: str) -> bool:
        """Tell a sender's devices their message was delivered or read; `False` when there is nobody to tell."""
        devices = await self.fetch_devices([messages.normalize_handle(sender)])
        return await self.send_receipt_envelope(kind, message_guid=message_guid, devices=devices)

    async def receive_events(self) -> AsyncIterator[ReceivedEvent]:
        """Everything Apple delivers until `close()`. When the connection is lost for good, that is raised."""
        while True:
            try:
                event = await self.events.get()
            except asyncio.QueueShutDown:
                if self.failure is not None:
                    raise CourierError(f"stopped receiving from Apple: {self.failure}") from self.failure
                return
            yield event

    async def send_and_wait(self, guid: str, *, payload: bytes, devices: list[Device], timeout_seconds: float) -> int:
        """Send, and return Apple's status. When Apple says nothing you get an error, but the text may still arrive."""
        confirmation: asyncio.Future[int] = asyncio.get_running_loop().create_future()
        self.confirmations[guid] = confirmation
        try:
            await self.send_encrypted(guid, payload=payload, devices=devices)
            return await wait_for_answer(
                confirmation, timeout_seconds=timeout_seconds, what=f"confirm the message {guid}"
            )
        finally:
            del self.confirmations[guid]

    async def connect_courier(self) -> None:
        """Connect under the token the sign-up registered: Apple delivers to no other."""
        courier = await self.open_courier(self.setup.push)
        if courier.token != self.setup.push.token:
            courier.abort()
            raise ProtocolError("Apple gave us a new push token; run `python -m scripts.sign_up` again, then start")
        try:
            await courier.send_subscription()
        except BaseException:
            courier.abort()
            raise
        self.courier = courier

    async def fetch_devices(self, handles: list[str]) -> list[Device]:
        """The devices behind each handle. We ask Apple only when we don't know one of them."""
        unique = list(dict.fromkeys(handles))
        if all(handle in self.devices for handle in unique):
            return [device for handle in unique for device in self.devices[handle]]
        return await self.query_devices(unique)

    async def query_devices(self, handles: list[str]) -> list[Device]:
        guid = messages.generate_message_guid()
        envelope = lookup.build_id_query_envelope(
            handles,
            guid=guid,
            push_token=self.connection.token,
            signer=self.setup.ids,
            self_handle=self.setup.handle,
            settings=self.settings,
        )
        answer: asyncio.Future[list[Device]] = asyncio.get_running_loop().create_future()
        self.pending_queries[guid] = answer
        try:
            await self.connection.send_message(topic=COURIER.topic_madrid, payload=envelope)
            return await wait_for_answer(
                answer, timeout_seconds=ID_QUERY.response_timeout_seconds, what="answer the lookup"
            )
        finally:
            del self.pending_queries[guid]

    async def refresh_devices(self, handles: list[str]) -> list[Device]:
        """Forget what we knew about these handles, then ask Apple again."""
        for handle in handles:
            self.devices.pop(handle, None)
        return await self.query_devices(list(dict.fromkeys(handles)))

    async def send_encrypted(self, guid: str, *, payload: bytes, devices: list[Device]) -> None:
        sealed = [
            build_envelope_device(
                device, payload=self.seal_message_to_device(device, bundle=device.prekey_bundle, payload=payload)
            )
            for device in devices
            if device.push_token != self.connection.token and device.prekey_bundle is not None
        ]
        if not sealed:
            raise UnsupportedDeviceError("none of the recipients' devices can receive PQ3 messages")
        # Saved first: a crash after the send would otherwise seal the next message under the same key.
        self.save_state()
        await self.send_envelope(
            MadridCommand.MESSAGE, guid=guid, devices=sealed, encryption_mode=EncryptionMode.PAIR_TETRA
        )

    async def send_receipt_envelope(self, kind: ReceiptKind, *, message_guid: str, devices: list[Device]) -> bool:
        addressees = [
            build_envelope_device(device, payload=None)
            for device in devices
            if device.push_token != self.connection.token
        ]
        if not addressees:
            return False
        await self.send_envelope(MadridCommand(kind), guid=message_guid, devices=addressees, encryption_mode=None)
        return True

    async def send_envelope(
        self,
        command: MadridCommand,
        *,
        guid: str,
        devices: list[EnvelopeDevice],
        encryption_mode: EncryptionMode | None,
    ) -> None:
        envelope = messages.build_message_envelope(
            command,
            guid=guid,
            message_id=self.connection.take_message_id(),
            sender=self.setup.handle,
            user_agent=self.settings.device_user_agent,
            devices=devices,
            encryption_mode=encryption_mode,
        )
        await self.connection.send_message(topic=COURIER.topic_madrid, payload=envelope)

    def seal_message_to_device(self, device: Device, *, bundle: TetraPrekeyBundle, payload: bytes) -> bytes:
        """Encrypt for one device, in a new session when its keys changed since we started the last one."""
        us, them = self.build_parties(device, bundle=bundle)
        if (sessions := self.sessions.get(device.push_token)) is None:
            sessions = TetraSessions(current=start_session(bundle, us=us, them=them))
            self.sessions[device.push_token] = sessions
        elif sessions.current.prekey_hash not in (b"", bundle.prekey_hash):
            sessions.replace_current(start_session(bundle, us=us, them=them))
        return sessions.current.seal_message(
            payload,
            device_private_key=self.setup.identity.device_private_key,
            authenticated_data=COURIER.topic_madrid.encode(),
        ).to_bytes()

    def open_message(self, message: TetraMessage, *, sender: Device) -> bytes:
        """Decrypt a message, with a new session when the sender started one."""
        if (bundle := sender.prekey_bundle) is None:
            raise EncryptionError(f"{sender.handle} sent a PQ3 message from a device that publishes no PQ3 keys")
        opening_keys: tuple[bytes, ...] = ()
        if (sessions := self.sessions.get(sender.push_token)) is not None:
            opening_keys = sessions.opening_keys
            try:
                return sessions.open_message(message, accepted_authenticated_data=MADRID.accepted_authenticated_data)
            except EncryptionError:
                # Apple may deliver the message that started a session twice. The second must not start it over.
                if message.ecdh_public_key in opening_keys:
                    raise
        us, them = self.build_parties(sender, bundle=bundle)
        session = accept_session(message, identity=self.setup.identity, us=us, them=them)
        plaintext = session.open_message(message, accepted_authenticated_data=MADRID.accepted_authenticated_data)
        if sessions is None:
            self.sessions[sender.push_token] = sessions = TetraSessions(current=session)
        else:
            sessions.replace_current(session)
        sessions.opening_keys = (*opening_keys, message.ecdh_public_key)
        return plaintext

    def build_parties(
        self, device: Device, *, bundle: TetraPrekeyBundle
    ) -> tuple[ConversationParty, ConversationParty]:
        """Us and them, as the keys of a session name both."""
        us = ConversationParty(
            handle=self.setup.handle,
            push_token=self.connection.token,
            device_public_key=self.setup.identity.device_public_key,
        )
        them = ConversationParty(
            handle=device.handle, push_token=device.push_token, device_public_key=bundle.device_public_key
        )
        return us, them

    async def read_packets(self) -> None:
        """Read until `close()`, and connect again whenever the connection breaks."""
        try:
            while True:
                try:
                    await self.handle_packet(await self.connection.read_packet_with_keepalives())
                except CourierError as error:
                    await self.reconnect(error)
        except Exception as error:
            logger.exception("stopped receiving from Apple")
            self.failure = error
        finally:
            self.events.shutdown()

    async def reconnect(self, failure: CourierError) -> None:
        """Try a few times, pausing longer each time. Apple delivers again whatever we did not confirm, so we drop what
        was half done."""
        self.connection.abort()
        self.courier = None
        while not self.incoming.empty():
            self.incoming.get_nowait()
        for answer in self.pending_queries.values():
            if not answer.done():
                answer.set_exception(CourierError(f"the connection broke before Apple answered: {failure}"))
        for delay in COURIER.reconnect_delays_seconds:
            await asyncio.sleep(delay)
            try:
                await self.connect_courier()
            except CourierError as error:
                failure = error
            else:
                return
        raise failure

    async def handle_packet(self, packet: codec.PackedPacket) -> None:
        match packet.command:
            case CourierCommand.KEEPALIVE:
                await self.connection.send_keepalive_ack()
            case CourierCommand.ACK:
                self.handle_ack(packet)
            case CourierCommand.MESSAGE:
                await self.handle_notification(packet)

    def handle_ack(self, packet: codec.PackedPacket) -> None:
        status = packet.find_field(AckField.STATUS)
        if status not in COURIER.accepted_ack_statuses:
            self.events.put_nowait(DeliveryErrorEvent(error=f"Apple rejected a packet we sent: {status!r}"))

    async def handle_notification(self, packet: codec.PackedPacket) -> None:
        """Handle the answers somebody waits for right away. The rest waits its turn, because a message from somebody
        new needs such an answer first."""
        try:
            envelope = messages.find_envelope(packet)
            if envelope is not None and envelope.command == MadridCommand.ID_QUERY_REPLY:
                self.handle_lookup_reply(envelope)
            elif envelope is not None and envelope.command == MadridCommand.SEND_CONFIRM:
                self.handle_send_confirm(envelope)
            else:
                self.incoming.put_nowait(Notification(packet=packet, envelope=envelope))
                return
        except Exception as error:
            logger.exception("could not read what Apple sent")
            self.report_unreadable(error)
        await self.connection.acknowledge(packet)

    async def deliver_notifications(self) -> None:
        """Handle what Apple sent one by one, in order, and confirm each, even one we could not read. Apple delivers
        again whatever we do not confirm."""
        while True:
            notification = await self.incoming.get()
            try:
                if (envelope := notification.envelope) is None:
                    self.deliver_outside_madrid(notification.packet)
                else:
                    await self.deliver_envelope(envelope)
                await self.connection.acknowledge(notification.packet)
            except (CourierError, AnswerTimeoutError) as error:
                logger.warning("could not handle a notification; Apple delivers it again", error=str(error))
            except Exception as error:
                logger.exception("could not read what Apple sent")
                self.report_unreadable(error)
                with suppress(CourierError):
                    await self.connection.acknowledge(notification.packet)

    def report_unreadable(self, error: Exception) -> None:
        self.events.put_nowait(
            UnsupportedEvent(reason=UnsupportedReason.COULD_NOT_PROCESS, error=f"{type(error).__name__}: {error}")
        )

    def deliver_outside_madrid(self, packet: codec.PackedPacket) -> None:
        if packet.get_field_bytes(NotificationField.TOPIC_HASH) != codec.hash_topic(COURIER.topic_private_ids):
            # Apple's own client subscribes to this topic too, but we do not read what it carries.
            self.events.put_nowait(UnsupportedEvent(reason=UnsupportedReason.OTHER_TOPIC))
            return
        message = messages.ControlMessage.model_validate_json(packet.get_field_bytes(NotificationField.PAYLOAD))
        if message.command in MADRID.refresh_commands:
            self.events.put_nowait(RegistrationRefreshEvent(command=message.command))

    async def deliver_envelope(self, envelope: messages.Envelope) -> None:
        match envelope.command:
            case MadridCommand.MESSAGE | MadridCommand.EDIT_OR_UNSEND:
                await self.deliver_message(envelope)
            case MadridCommand.DELIVERY_ERROR:
                self.deliver_delivery_error(envelope)
            case MadridCommand.KEY_MISMATCH:
                self.deliver_key_mismatch(envelope)
            case command if (kind := MADRID.receipt_kinds.get(command)) is not None:
                self.events.put_nowait(
                    ReceiptEvent(
                        kind=kind,
                        message_guid=envelope.message_guid,
                        sender=envelope.sender,
                        timestamp_nanoseconds=envelope.timestamp_nanoseconds,
                    )
                )
            case _:
                self.events.put_nowait(build_unsupported_event(envelope, reason=UnsupportedReason.UNHANDLED_COMMAND))

    def handle_send_confirm(self, envelope: messages.Envelope) -> None:
        # Apple states a status only when it rejected the message.
        status = COURIER.ack_status_ok if envelope.status is None else envelope.status
        self.events.put_nowait(SendConfirmEvent(message_guid=envelope.message_guid, status=status))
        if envelope.message_guid is None:
            return
        sent = self.sent_texts.pop(envelope.message_guid, None) if status == MADRID.stale_key_status else None
        if status == MADRID.stale_key_status and sent is None:
            # Another device rejected the first copy too, and we already sent the second.
            return
        confirmation = self.confirmations.get(envelope.message_guid)
        if confirmation is not None and not confirmation.done():
            confirmation.set_result(status)
        elif sent is not None:
            self.start_task(self.send_again(envelope.message_guid, sent=sent))

    def handle_lookup_reply(self, envelope: messages.Envelope) -> None:
        answer = None if envelope.message_guid is None else self.pending_queries.get(envelope.message_guid)
        if answer is None or answer.done():
            # It came after we stopped waiting.
            return
        try:
            devices = lookup.parse_lookup_reply(envelope)
        except (IMessageError, ValueError) as error:
            answer.set_exception(error)
            return
        for handle in {device.handle for device in devices}:
            self.devices[handle] = tuple(device for device in devices if device.handle == handle)
        self.save_state()
        answer.set_result(devices)

    async def deliver_message(self, envelope: messages.Envelope) -> None:
        if envelope.encryption_mode not in (EncryptionMode.PAIR_TETRA, EncryptionMode.TETRA):
            self.events.put_nowait(build_unsupported_event(envelope, reason=UnsupportedReason.OLDER_ENCRYPTION))
            return
        if envelope.message_guid in self.delivered_guids:
            # Apple delivers a message again when our confirmation did not reach it.
            return
        if envelope.payload is None or envelope.message_guid is None:
            raise ProtocolError("an encrypted message arrived without its content or its GUID")
        sender = await self.fetch_sender(envelope)
        plaintext = self.open_message(parse_tetra_message(envelope.payload), sender=sender)
        self.delivered_guids.append(envelope.message_guid)
        self.save_state()
        if envelope.command == MadridCommand.EDIT_OR_UNSEND:
            self.events.put_nowait(build_unsupported_event(envelope, reason=UnsupportedReason.EDIT_OR_UNSEND))
            return
        message = messages.find_text_message(
            plaintext, sender=sender.handle, timestamp_nanoseconds=envelope.timestamp_nanoseconds
        )
        if message is None:
            self.events.put_nowait(build_unsupported_event(envelope, reason=UnsupportedReason.NOT_A_TEXT_MESSAGE))
            return
        self.events.put_nowait(message)
        if envelope.receipt_requested:
            await self.send_receipt_envelope(ReceiptKind.DELIVERED, message_guid=message.message_guid, devices=[sender])

    async def fetch_sender(self, envelope: messages.Envelope) -> Device:
        """The device that sent a message. We ask Apple when we don't know it yet."""
        if envelope.sender is None or envelope.sender_token is None:
            raise ProtocolError("an encrypted message arrived without its sender")
        if (device := self.find_device(envelope.sender_token)) is None:
            await self.query_devices([envelope.sender])
            if (device := self.find_device(envelope.sender_token)) is None:
                raise UnsupportedDeviceError(f"Apple does not list the device of {envelope.sender} that wrote to us")
        # One device answers to every handle of its owner, and the keys are bound to the one it wrote under.
        return device.model_copy(update={"handle": envelope.sender})

    def find_device(self, push_token: bytes) -> Device | None:
        listed = (device for devices in self.devices.values() for device in devices)
        return next((device for device in listed if device.push_token == push_token), None)

    def deliver_delivery_error(self, envelope: messages.Envelope) -> None:
        # The other device lost the session, so our next message starts a new one. Apple says so in two ways.
        is_session_lost = envelope.failure_status == MADRID.tetra_failure_status or MADRID.tetra_failure_name in (
            envelope.failure_message or ""
        )
        if envelope.sender_token is not None and is_session_lost:
            self.sessions.pop(envelope.sender_token, None)
            self.save_state()
        self.events.put_nowait(
            DeliveryErrorEvent(
                message_guid=envelope.failed_message_guid,
                status=envelope.failure_status,
                error=envelope.failure_message,
                sender_token=envelope.sender_token,
            )
        )

    def deliver_key_mismatch(self, envelope: messages.Envelope) -> None:
        """Forget the device's session and its handles, so the next text looks them up again."""
        self.sessions.pop(envelope.sender_token, None)
        self.devices = {
            handle: devices
            for handle, devices in self.devices.items()
            if all(device.push_token != envelope.sender_token for device in devices)
        }
        self.save_state()
        self.events.put_nowait(KeyMismatchEvent(sender=envelope.sender, sender_token=envelope.sender_token))

    def load_state(self) -> None:
        state = self.store.load()
        self.devices = dict(state.devices)
        self.sessions = dict(state.sessions)
        self.delivered_guids = deque(state.delivered_guids, maxlen=STATE_FILE.maximum_delivered_guids)

    def save_state(self) -> None:
        self.store.save(
            StoredState(devices=self.devices, sessions=self.sessions, delivered_guids=tuple(self.delivered_guids))
        )

    def release_lock(self) -> None:
        if self.lock is not None:
            self.lock.close()
            self.lock = None


async def wait_for_answer[Answer](answer: asyncio.Future[Answer], *, timeout_seconds: float, what: str) -> Answer:
    try:
        async with asyncio.timeout(timeout_seconds):
            return await answer
    except TimeoutError as error:
        raise AnswerTimeoutError(f"Apple did not {what} within {timeout_seconds} seconds") from error


def build_envelope_device(device: Device, *, payload: bytes | None) -> EnvelopeDevice:
    """A device's entry in an envelope. A receipt has no payload, and only a message asks for a receipt."""
    return EnvelopeDevice(
        handle=device.handle,
        push_token=device.push_token,
        session_token=device.session_token,
        payload=payload,
        encryption_mode=EncryptionMode.PAIR if payload is None else EncryptionMode.PAIR_TETRA,
        receipt_requested=payload is not None,
    )


def build_unsupported_event(envelope: messages.Envelope, *, reason: UnsupportedReason) -> UnsupportedEvent:
    return UnsupportedEvent(
        reason=reason,
        command=envelope.command,
        sender=envelope.sender,
        message_guid=envelope.message_guid,
        encryption_mode=envelope.encryption_mode,
    )
