from pydantic import AliasPath, BaseModel, ConfigDict, Field

from async_imessage.enums import ReceiptKind


class IMessageModel(BaseModel):
    model_config = ConfigDict(
        validate_by_name=True,
        extra="ignore",
        hide_input_in_errors=True,
        ser_json_bytes="base64",
        val_json_bytes="base64",
    )


class DeviceProfile(IMessageModel):
    os_version: str = "13.4.1"
    os_build: str = "22F82"
    hardware_model: str = "MacBookPro18,3"


class DeviceIdentity(IMessageModel):
    unique_device_id: str
    client_info: str
    local_user_uuid: str


class AnisetteData(IMessageModel):
    one_time_password: str = Field(repr=False)
    machine_id: str = Field(repr=False)
    routing_info: str
    local_user_uuid: str
    unique_device_id: str
    client_time: str
    client_info: str


class GrandSlamStatus(IMessageModel):
    error_code: int | None = Field(None, alias="ec")
    error_message: str | None = Field(None, alias="em")
    error_description: str | None = Field(None, alias="ed")
    authentication_action: str | None = Field(None, alias="au")


class GrandSlamEnvelope(IMessageModel):
    response: dict[str, object] = Field(alias="Response")
    status: GrandSlamStatus | None = Field(None, validation_alias=AliasPath("Response", "Status"))


class DeviceProvisioning(IMessageModel):
    client_secret: bytes = Field(repr=False)
    metadata: bytes = Field(repr=False)
    machine_identifier: bytes = Field(repr=False)
    routing_info: str


class NGMIdentity(IMessageModel):
    device_private_key: bytes = Field(repr=False)
    prekey_private_key: bytes = Field(repr=False)
    kem_seed: bytes = Field(repr=False)
    prekey_timestamp: float


class MessageIdentity(IMessageModel):
    signing_key: bytes = Field(repr=False)
    encryption_key_der: bytes = Field(repr=False)


class CertifiedKey(IMessageModel):
    certificate_der: bytes
    key_der: bytes = Field(repr=False)


class PushIdentity(CertifiedKey):
    token: bytes = b""


class AccountState(IMessageModel):
    handle: str
    device: DeviceIdentity
    provisioning: DeviceProvisioning
    ngm_identity: NGMIdentity
    message_identity: MessageIdentity
    push: PushIdentity
    ids: CertifiedKey


class TetraPrekeyBundle(IMessageModel):
    device_public_key: bytes
    ecdh_prekey: bytes
    kem_prekey: bytes
    prekey_hash: bytes


class Device(IMessageModel):
    handle: str
    push_token: bytes
    session_token: bytes
    prekey_bundle: TetraPrekeyBundle | None


class TextMessage(IMessageModel):
    sender: str
    timestamp_nanoseconds: int | None
    text: str = Field(alias="t")
    handles: tuple[str, ...] = Field((), alias="p")
    message_guid: str = Field(alias="r")
    subject: str | None = Field(None, alias="s")
    group_id: str | None = Field(None, alias="gid")
    group_name: str | None = Field(None, alias="n")


class ReceiptEvent(IMessageModel):
    kind: ReceiptKind
    message_guid: str | None
    sender: str | None
    timestamp_nanoseconds: int | None
