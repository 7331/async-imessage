from pydantic import AliasChoices, AliasPath, Field, SecretStr

from async_imessage.models import GrandSlamStatus, IMessageModel
from async_imessage.sign_in.enums import SRPPasswordProtocol


class TwoFactorStatusReply(IMessageModel):
    status: GrandSlamStatus | None = Field(
        None, validation_alias=AliasChoices(AliasPath("Response", "Status"), "Status")
    )
    error_code: int | None = Field(None, alias="ec")
    error_message: str | None = Field(None, alias="em")


class InitResponse(IMessageModel):
    protocol: SRPPasswordProtocol = Field(alias="sp")
    salt: bytes = Field(alias="s")
    iterations: int = Field(alias="i")
    server_public: bytes = Field(alias="B")
    cookie: SecretStr = Field(alias="c")


class CompleteResponse(IMessageModel):
    status: GrandSlamStatus | None = Field(None, alias="Status")
    server_proof: bytes = Field(alias="M2")
    encrypted_session: bytes = Field(alias="spd")


class SealedSession(IMessageModel):
    dsid: int | str = Field(alias="DsPrsId")
    adsid: SecretStr | None = Field(None, alias="adsid")
    idms_token: SecretStr | None = Field(None, alias="GsIdmsToken")
    pet_token: SecretStr | bytes | None = Field(
        None,
        validation_alias=AliasChoices(
            AliasPath("t", "com.apple.gs.idms.pet", "token"), AliasPath("t", "com.apple.gs.idms.pet")
        ),
    )
    icloud_token: SecretStr | bytes | None = Field(
        None,
        validation_alias=AliasChoices(
            AliasPath("t", "com.apple.gs.icloud.auth", "token"), AliasPath("t", "com.apple.gs.icloud.auth")
        ),
    )


class DelegateLoginReply(IMessageModel):
    status: int | None = Field(None, validation_alias=AliasPath("delegates", "com.apple.private.ids", "status"))
    status_message: str | None = Field(
        None, validation_alias=AliasPath("delegates", "com.apple.private.ids", "status-message")
    )
    user_id: str | None = Field(
        None,
        validation_alias=AliasChoices(
            AliasPath("delegates", "com.apple.private.ids", "service-data", "realm-user-id"),
            AliasPath("delegates", "com.apple.private.ids", "service-data", "profile-id"),
        ),
    )
    authentication_token: SecretStr | None = Field(
        None, validation_alias=AliasPath("delegates", "com.apple.private.ids", "service-data", "auth-token")
    )
    message: str | None = Field(None, validation_alias=AliasChoices("message", "title"))


class AppleSession(IMessageModel):
    dsid: str
    user_id: str
    authentication_token: SecretStr
