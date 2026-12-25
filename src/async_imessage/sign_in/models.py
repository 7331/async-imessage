from typing import Annotated

from pydantic import AliasPath, BeforeValidator, Field, SecretStr, StrictBytes, StrictInt, StrictStr

from async_imessage.models import IMessageModel, WireModel
from async_imessage.sign_in.constants import GRAND_SLAM, MOBILE_ME, SRP, SRPPasswordProtocol


def read_optional_text(value: object) -> object:
    # Apple also sends an empty string for a value it does not have.
    return None if value == "" else value


def read_service_token(value: object) -> object:
    # Apple sends a token as text, as bytes, or inside a dictionary of its own.
    match value:
        case dict() as entry:
            return read_service_token(entry.get(GRAND_SLAM.keys.credential))
        case bytes() as raw:
            return raw.decode() or None
        case _:
            return read_optional_text(value)


def read_account_identifier(value: object) -> object:
    # Apple sends the number as text or as an integer.
    return str(value) if isinstance(value, int) else value


type OptionalText = Annotated[StrictStr | None, BeforeValidator(read_optional_text)]
type OptionalSecret = Annotated[SecretStr | None, BeforeValidator(read_optional_text)]
type ServiceToken = Annotated[SecretStr | None, BeforeValidator(read_service_token)]
type AccountIdentifier = Annotated[StrictStr, BeforeValidator(read_account_identifier), Field(min_length=1)]


class GrandSlamStatus(WireModel):
    """How Apple says a request went. Without an error code it went well."""

    error_code: StrictInt | None = Field(default=None, alias=GRAND_SLAM.keys.error_code)
    error_message: StrictStr | None = Field(default=None, alias=GRAND_SLAM.keys.error_message)
    authentication_action: OptionalText = Field(default=None, alias=GRAND_SLAM.keys.authentication_action)

    @property
    def is_success(self) -> bool:
        return self.error_code in (None, GRAND_SLAM.status_success)


class GrandSlamResponse(WireModel):
    """What every answer of Apple's sign-in service may carry."""

    status: GrandSlamStatus | None = Field(default=None, alias=GRAND_SLAM.keys.status)


class InitResponse(GrandSlamResponse):
    """What we prove the password against."""

    protocol: SRPPasswordProtocol = Field(alias=GRAND_SLAM.keys.protocol)
    salt: StrictBytes = Field(alias=GRAND_SLAM.keys.salt, min_length=1)
    iterations: StrictInt = Field(
        alias=GRAND_SLAM.keys.iterations, ge=SRP.minimum_iterations, le=SRP.maximum_iterations
    )
    server_public: StrictBytes = Field(
        alias=GRAND_SLAM.keys.server_public_key, min_length=1, max_length=SRP.group_bytes
    )
    cookie: SecretStr = Field(alias=GRAND_SLAM.keys.cookie)


class CompleteResponse(GrandSlamResponse):
    """Apple's own proof, and the session encrypted under the key we now share."""

    server_proof: StrictBytes = Field(alias=GRAND_SLAM.keys.server_proof)
    encrypted_session: StrictBytes = Field(alias=GRAND_SLAM.keys.encrypted_session)


class GrandSlamEnvelope(WireModel):
    """The outside of an answer. Apple puts the status inside the response, or beside it when there is none."""

    response: dict[str, object] | None = Field(default=None, alias=GRAND_SLAM.keys.response)
    status: GrandSlamStatus | None = Field(default=None, alias=GRAND_SLAM.keys.status)


class SealedSession(WireModel):
    """The session once decrypted."""

    dsid: AccountIdentifier = Field(alias=GRAND_SLAM.keys.dsid)
    adsid: OptionalSecret = Field(default=None, alias=GRAND_SLAM.keys.adsid)
    idms_token: OptionalSecret = Field(default=None, alias=GRAND_SLAM.keys.idms_identity)
    pet_token: ServiceToken = Field(
        default=None, validation_alias=AliasPath(GRAND_SLAM.keys.tokens, GRAND_SLAM.keys.pet_service)
    )
    icloud_token: ServiceToken = Field(
        default=None, validation_alias=AliasPath(GRAND_SLAM.keys.tokens, GRAND_SLAM.keys.icloud_authentication_service)
    )


class SignInSession(IMessageModel):
    """An Apple ID signed in. The delegate login takes `delegate_token` for its password, and Apple leaves it out until
    two-factor is done."""

    dsid: str
    adsid: SecretStr | None
    identity_token: SecretStr | None
    delegate_token: SecretStr | None
    needs_two_factor: bool


class IdentityServiceData(WireModel):
    """The account and token iMessage registers with."""

    authentication_token: SecretStr = Field(alias=MOBILE_ME.keys.ids_authentication)
    profile_id: OptionalText = Field(default=None, alias=MOBILE_ME.keys.ids_profile_id)
    realm_user_id: OptionalText = Field(default=None, alias=MOBILE_ME.keys.ids_realm_user_id)


class IdentityServiceDelegate(WireModel):
    """How the login to the identity service went."""

    status: StrictInt | None = Field(default=None, alias=MOBILE_ME.keys.status)
    status_message: OptionalText = Field(default=None, alias=MOBILE_ME.keys.status_message)
    service_data: IdentityServiceData | None = Field(default=None, alias=MOBILE_ME.keys.service_data)


class DelegateAnswer(WireModel):
    """The answer to the delegate login. Without the delegate, Apple may say why."""

    private_ids: IdentityServiceDelegate | None = Field(
        default=None, validation_alias=AliasPath(MOBILE_ME.keys.delegates, MOBILE_ME.keys.private_ids)
    )
    message: OptionalText = Field(default=None, alias=MOBILE_ME.keys.message)
    title: OptionalText = Field(default=None, alias=MOBILE_ME.keys.title)


class AppleSession(IMessageModel):
    """What a full sign-in ends with: the account, and the token its device is registered with."""

    dsid: str
    user_id: str
    authentication_token: SecretStr
