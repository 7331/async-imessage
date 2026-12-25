from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from async_imessage.courier.constants import MADRID
from async_imessage.enums import ReceiptKind, UnsupportedReason
from async_imessage.tetra.constants import TETRA

type TetraKey = Annotated[bytes, Field(min_length=TETRA.key_bytes, max_length=TETRA.key_bytes)]

# How a model writes its bytes into a JSON file.
BASE64_JSON = ConfigDict(ser_json_bytes="base64", val_json_bytes="base64")


class IMessageModel(BaseModel, frozen=True):
    """Base for every value we pass around. An error about one never quotes the value, which may be a key or a text."""

    model_config = ConfigDict(hide_input_in_errors=True)


class WireModel(IMessageModel):
    """Base for what we read from Apple, which may hold more than we know of."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")


class StateModel(IMessageModel):
    """Base for what we save in the state folder."""

    model_config = ConfigDict(extra="forbid", **BASE64_JSON)


class TetraPrekeyBundle(StateModel):
    """The keys another device publishes for PQ3, once we checked that it signed them."""

    device_public_key: TetraKey
    ecdh_prekey: TetraKey
    kem_prekey: bytes
    prekey_hash: bytes


class Device(StateModel):
    """One device of one handle. Without PQ3 keys we can only tell it that its message arrived."""

    handle: str
    push_token: bytes
    session_token: bytes
    prekey_bundle: TetraPrekeyBundle | None


class TextMessage(WireModel):
    """The decrypted inside of a `c = 100` message, in Apple's spelling, with who sent it and when."""

    sender: str
    timestamp_nanoseconds: int | None
    text: str = Field(alias=MADRID.keys.text)
    handles: tuple[str, ...] = Field(default=(), alias=MADRID.keys.handles)
    message_guid: str = Field(alias=MADRID.keys.text_message_guid)
    subject: str | None = Field(default=None, alias=MADRID.keys.subject)
    group_id: str | None = Field(default=None, alias=MADRID.keys.group_id)
    group_name: str | None = Field(default=None, alias=MADRID.keys.group_name)


class ReceiptEvent(IMessageModel):
    """Apple told us a message we sent was delivered or read."""

    kind: ReceiptKind
    message_guid: str | None
    sender: str | None
    timestamp_nanoseconds: int | None


class SendConfirmEvent(IMessageModel):
    """Per-device status for a message we sent; 0 means accepted."""

    message_guid: str | None
    status: int


class DeliveryErrorEvent(IMessageModel):
    """Apple could not deliver a message we sent."""

    message_guid: str | None = None
    status: int | None = None
    error: str | None = None
    sender_token: bytes | None = None


class KeyMismatchEvent(IMessageModel):
    """The other device asked us to drop the session because their keys changed."""

    sender: str | None
    sender_token: bytes | None


class RegistrationRefreshEvent(IMessageModel):
    """Apple's control topic says our registration is stale; run `python -m scripts.sign_up` again."""

    command: int


class UnsupportedEvent(IMessageModel):
    """Something we received but don't handle yet: reactions, edits, typing, older encryption. `reason` says which, and
    the other fields what we know about it."""

    reason: UnsupportedReason
    command: int | None = None
    sender: str | None = None
    message_guid: str | None = None
    encryption_mode: str | None = None
    error: str | None = None


type ReceivedEvent = (
    TextMessage
    | ReceiptEvent
    | SendConfirmEvent
    | DeliveryErrorEvent
    | KeyMismatchEvent
    | RegistrationRefreshEvent
    | UnsupportedEvent
)
