from pydantic import AliasChoices, AliasPath, Field

from async_imessage.enums import EncryptionMode
from async_imessage.models import IMessageModel


class PackedPacket(IMessageModel):
    command: int
    attributes: tuple[tuple[int | bytes, object], ...]


class EnvelopeDevice(IMessageModel):
    handle: str = Field(alias="tP")
    push_token: bytes = Field(alias="t")
    session_token: bytes = Field(alias="sT")
    payload: bytes | None = Field(None, alias="P")
    encryption_mode: EncryptionMode = Field(EncryptionMode.PAIR, alias="E")
    receipt_requested: bool = Field(default=False, alias="D")


class Envelope(IMessageModel):
    command: int = Field(alias="c")
    message_guid: bytes | str | None = Field(None, alias="U")
    sender: str | None = Field(None, alias="sP")
    sender_token: bytes | None = Field(None, alias="t")
    timestamp_nanoseconds: int | None = Field(None, alias="e")
    payload: bytes | None = Field(None, alias="P")
    encryption_mode: str | None = Field(None, alias="E")
    body: bytes | None = Field(None, alias="b")


class LookupIdentity(IMessageModel):
    push_token: bytes = Field(alias="push-token")
    session_token: bytes = Field(alias="session-token")
    prekey_data: bytes | None = Field(
        None, validation_alias=AliasPath("client-data", "public-message-ngm-device-prekey-data-key")
    )
    device_identity: bytes | None = Field(
        None,
        validation_alias=AliasChoices(
            "kt-loggable-data",
            AliasPath("client-data", "kt-loggable-data"),
            AliasPath("client-data", "ngm-message-protection-public-data-registered"),
        ),
    )


class LookupHandleEntry(IMessageModel):
    identities: list[LookupIdentity] = Field(default_factory=list)


class LookupReply(IMessageModel):
    status: int | None = None
    results: dict[str, LookupHandleEntry] = Field(default_factory=dict)
