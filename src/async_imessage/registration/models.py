from typing import Annotated

import httpx
from pydantic import AfterValidator, AliasPath, Field, StrictBytes, StrictInt, StrictStr

from async_imessage.models import WireModel
from async_imessage.registration.constants import IDS


class ServerBag(WireModel):
    """Apple's list of addresses as it arrives, with the certificates behind the signature."""

    bag: StrictBytes = Field(alias=IDS.keys.bag)
    signature: StrictBytes = Field(alias=IDS.keys.signature)
    certificates_der: tuple[StrictBytes, ...] = Field(alias=IDS.keys.certificates, min_length=1)


def require_apple_url(url: str) -> str:
    # We send the account's keys there.
    parsed = httpx.URL(url)
    if parsed.scheme != "https" or parsed.userinfo or not parsed.host.endswith(IDS.allowed_host_suffix):
        raise ValueError(f"{url} is not an address of Apple's")
    return url


type AppleURL = Annotated[StrictStr, AfterValidator(require_apple_url)]


class ServiceAddresses(WireModel):
    """Where Apple's identity service is."""

    authenticate_url: AppleURL = Field(alias=IDS.bag_key_authenticate_ds)
    register_url: AppleURL = Field(alias=IDS.bag_key_register)


class AuthenticationCertificateReply(WireModel):
    """The certificate for our registration key, or Apple's reason for giving none."""

    status: StrictInt | None = Field(default=None, alias=IDS.keys.status)
    alert_body: StrictStr | None = Field(default=None, validation_alias=AliasPath(IDS.keys.alert, IDS.keys.body))
    certificate: StrictBytes | None = Field(default=None, alias=IDS.keys.certificate)


class RegistrationReply(WireModel):
    """The answer to a registration. The request, the service and the account each have a status."""

    status: StrictInt | None = Field(default=None, alias=IDS.keys.status)
    service_status: StrictInt | None = Field(
        default=None, validation_alias=AliasPath(IDS.keys.services, 0, IDS.keys.status)
    )
    account_status: StrictInt | None = Field(
        default=None, validation_alias=AliasPath(IDS.keys.services, 0, IDS.keys.users, 0, IDS.keys.status)
    )
    certificate: StrictBytes | None = Field(
        default=None, validation_alias=AliasPath(IDS.keys.services, 0, IDS.keys.users, 0, IDS.keys.certificate)
    )
