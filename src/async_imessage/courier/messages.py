import gzip
import plistlib
import uuid
from typing import Annotated

from pydantic import AliasChoices, BeforeValidator, Field

from async_imessage.courier import codec
from async_imessage.courier.constants import COURIER, MADRID
from async_imessage.courier.enums import MadridCommand, NotificationField
from async_imessage.enums import EncryptionMode
from async_imessage.http import decode_gzip, load_plist, parse_model, parse_plist_dictionary
from async_imessage.models import TextMessage, WireModel
from async_imessage.registration.constants import IDS


class EnvelopeDevice(WireModel):
    """One device's entry in an envelope we send. A field that holds its default is left out."""

    handle: str = Field(alias=MADRID.keys.handle)
    push_token: bytes = Field(alias=MADRID.keys.sender_token)
    session_token: bytes = Field(alias=MADRID.keys.session_token)
    payload: bytes | None = Field(default=None, alias=MADRID.keys.payload)
    encryption_mode: EncryptionMode = Field(default=EncryptionMode.PAIR, alias=MADRID.keys.encryption)
    receipt_requested: bool = Field(default=False, alias=MADRID.keys.receipt_requested)


def decode_guid_field(value: object) -> object:
    # Apple writes a GUID as its 16 bytes; in Python the string is handed over as it is.
    return decode_message_guid(value) if isinstance(value, bytes) else value


type MessageGuid = Annotated[str, BeforeValidator(decode_guid_field)]


class Envelope(WireModel):
    """A message about iMessage as Apple delivers it. Apple leaves `E` out for the oldest encryption."""

    command: int = Field(alias=MADRID.keys.command)
    message_guid: MessageGuid | None = Field(default=None, alias=MADRID.keys.message_guid)
    sender: str | None = Field(default=None, alias=MADRID.keys.sender)
    sender_token: bytes | None = Field(default=None, alias=MADRID.keys.sender_token)
    timestamp_nanoseconds: int | None = Field(default=None, alias=MADRID.keys.timestamp)
    payload: bytes | None = Field(default=None, alias=MADRID.keys.payload)
    encryption_mode: str = Field(default=EncryptionMode.PAIR, alias=MADRID.keys.encryption)
    receipt_requested: bool = Field(default=False, alias=MADRID.keys.receipt_requested)
    status: int | None = Field(default=None, alias=MADRID.keys.status)
    failed_message_guid: MessageGuid | None = Field(default=None, alias=MADRID.keys.failed_message_guid)
    failure_status: int | None = Field(default=None, alias=MADRID.keys.failure_status)
    failure_message: str | None = Field(default=None, alias=MADRID.keys.failure_message)
    body: bytes | None = Field(default=None, alias=MADRID.keys.body)


class ControlMessage(WireModel):
    """A message on Apple's control topic, which is JSON. Some of Apple's services write `command` in full."""

    command: int = Field(validation_alias=AliasChoices(MADRID.keys.command, IDS.keys.command))


def generate_message_guid() -> str:
    return str(uuid.uuid4()).upper()


def encode_message_guid(guid: str) -> bytes:
    """The 16 bytes behind a GUID string, which is what Apple's `U` field holds."""
    return uuid.UUID(guid).bytes


def decode_message_guid(raw: bytes) -> str:
    return str(uuid.UUID(bytes=raw)).upper()


def normalize_handle(raw: str) -> str:
    """Turn an email or phone number into the `mailto:` or `tel:` URI Apple routes on."""
    text = raw.strip()
    if text.startswith((MADRID.email_scheme, MADRID.phone_scheme)):
        return text
    if MADRID.email_sign in text:
        return f"{MADRID.email_scheme}{text}"
    number = text.translate(str.maketrans("", "", MADRID.phone_separators))
    if not number.removeprefix(MADRID.phone_prefix).isdecimal():
        raise ValueError(f"{raw!r} is neither an email address nor a phone number")
    return f"{MADRID.phone_scheme}{number}"


def arrange_handles(handles: list[str], *, self_handle: str) -> list[str]:
    """Sorted, deduplicated, without us, with us last: the order Apple expects in `p`."""
    ordered = sorted({handle for handle in handles if handle != self_handle})
    ordered.append(self_handle)
    return ordered


def build_text_message_payload(*, text: str, handles: list[str], guid: str, subject: str | None) -> bytes:
    """The gzipped inner plist for a text message."""
    keys = MADRID.keys
    document: dict[str, object] = {
        keys.group_version: MADRID.group_version,
        keys.handles: handles,
        keys.participants_version: 0,
        keys.text_message_guid: guid,
        keys.text: text,
        keys.version: MADRID.message_version,
    }
    if subject:
        document[keys.subject] = subject
    raw = plistlib.dumps(document, fmt=plistlib.FMT_BINARY)
    return gzip.compress(raw, compresslevel=MADRID.gzip_level, mtime=0)


def find_text_message(data: bytes, *, sender: str, timestamp_nanoseconds: int | None) -> TextMessage | None:
    """The text in a decrypted payload, or `None` when it is typing, a reaction or a balloon."""
    document = parse_plist_dictionary(decode_gzip(data), what="the inner message")
    if MADRID.keys.text not in document or any(key in document for key in MADRID.unsupported_inner_keys):
        return None
    return parse_model(
        document | {"sender": sender, "timestamp_nanoseconds": timestamp_nanoseconds},
        model_class=TextMessage,
        what="the inner text message",
    )


def build_message_envelope(
    command: MadridCommand,
    *,
    guid: str,
    message_id: int,
    sender: str,
    user_agent: str,
    devices: list[EnvelopeDevice],
    encryption_mode: EncryptionMode | None,
) -> bytes:
    """A command to other devices, with one entry for each."""
    keys = MADRID.keys
    document: dict[str, object] = {
        keys.message_guid: encode_message_guid(guid),
        keys.command: int(command),
        keys.devices: [device.model_dump(by_alias=True, exclude_defaults=True) for device in devices],
        keys.batch_count: MADRID.batch_count,
        keys.message_id: message_id,
        keys.sender: sender,
        keys.user_agent: user_agent,
        keys.version: MADRID.protocol_version,
    }
    if encryption_mode is not None:
        document[keys.encryption] = encryption_mode.value
    return plistlib.dumps(document, fmt=plistlib.FMT_BINARY)


def find_envelope(packet: codec.PackedPacket) -> Envelope | None:
    """The iMessage envelope in a notification, or `None` when it is about something else."""
    if packet.get_field_bytes(NotificationField.TOPIC_HASH) != codec.hash_topic(COURIER.topic_madrid):
        return None
    return parse_model(
        load_plist(packet.get_field_bytes(NotificationField.PAYLOAD), what="the notification's payload"),
        model_class=Envelope,
        what="a Madrid envelope",
    )
