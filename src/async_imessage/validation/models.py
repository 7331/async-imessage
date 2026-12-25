from pydantic import Field, StrictBytes, StrictInt

from async_imessage.models import IMessageModel, WireModel
from async_imessage.validation.constants import NAC


class NACRequestSecrets(IMessageModel):
    """The keys we make for one request. Apple seals its answer with the inner key."""

    outer_key: bytes = Field(repr=False)
    hmac_key: bytes = Field(repr=False)
    inner_key: bytes = Field(repr=False)
    slot: bytes = Field(repr=False)


class NACSession(IMessageModel):
    """What Apple gives us to make a stamp: the body we sign and its certificate, which goes into the stamp."""

    body: bytes = Field(repr=False)
    server_certificate: bytes


class ValidationCertificateReply(WireModel):
    certificate_chain: StrictBytes = Field(alias=NAC.keys.certificate)


class SessionInfoReply(WireModel):
    """Apple leaves the status out when all goes well."""

    status: StrictInt | None = Field(default=None, alias=NAC.keys.status)
    session_info: StrictBytes | None = Field(default=None, alias=NAC.keys.session_info)
