from typing import Annotated

from cryptography.hazmat import asn1
from pydantic import AliasPath, Field

from async_imessage.models import IMessageModel


class ServerBag(IMessageModel):
    bag: bytes


class ServiceAddresses(IMessageModel):
    authenticate_url: str = Field(alias="id-authenticate-ds-id")
    register_url: str = Field(alias="id-register")


class AuthenticationCertificateReply(IMessageModel):
    status: int | None = None
    alert_body: str | None = Field(None, validation_alias=AliasPath("alert", "body"))
    certificate: bytes | None = Field(None, alias="cert")


class RegistrationReply(IMessageModel):
    status: int | None = None
    service_status: int | None = Field(None, validation_alias=AliasPath("services", 0, "status"))
    account_status: int | None = Field(None, validation_alias=AliasPath("services", 0, "users", 0, "status"))
    certificate: bytes | None = Field(None, validation_alias=AliasPath("services", 0, "users", 0, "cert"))


class CertificateChain(IMessageModel):
    leaf_certificate_der: bytes = Field(alias="leaf_der_b64")
    intermediate_certificate_der: bytes = Field(alias="intermediate_der_b64")


class SignatureReply(IMessageModel):
    signature_der: bytes = Field(alias="sig_der_b64")


@asn1.sequence
class PublicMessageIdentity:
    signing_key: Annotated[bytes, asn1.Implicit(1)]
    encryption_key: Annotated[bytes, asn1.Implicit(2)]
