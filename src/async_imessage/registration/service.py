import asyncio
import gzip
import hashlib
import plistlib
import ssl
import struct
import zlib
from collections.abc import Sequence
from datetime import UTC, datetime
from http import HTTPMethod

from cryptography import x509

from async_imessage.certificates import verify_certificate_chain, verify_signature
from async_imessage.configuration import HTTP_HEADERS, SETUP_FILES, Settings
from async_imessage.courier import codec, lookup, messages
from async_imessage.courier.client import Courier, CourierOpener
from async_imessage.courier.constants import COURIER
from async_imessage.courier.enums import CourierCommand, MadridCommand
from async_imessage.crypto import encode_base64
from async_imessage.errors import AnswerTimeoutError, ProtocolError
from async_imessage.http import (
    AppleHTTPS,
    PlistValue,
    load_plist,
    parse_model,
    prepend_accept_header,
    read_plist_reply,
)
from async_imessage.models import Device
from async_imessage.registration.certificates import build_signed_parts, sign_ids_request
from async_imessage.registration.constants import IDS
from async_imessage.registration.hardware_signer import CertificateChain, HardwareSigner
from async_imessage.registration.identity import (
    IDSIdentity,
    MessageIdentity,
    NGMIdentity,
    PushIdentity,
    Registration,
)
from async_imessage.registration.models import (
    AuthenticationCertificateReply,
    RegistrationReply,
    ServerBag,
    ServiceAddresses,
)
from async_imessage.sign_in.models import AppleSession


async def fetch_service_addresses(
    transport: AppleHTTPS, *, settings: Settings, trusted_roots: Sequence[x509.Certificate], now: float
) -> ServiceAddresses:
    """Where Apple's identity service is. We check that Apple signed the list first."""
    reply = await transport.exchange(
        HTTPMethod.GET,
        url=IDS.bag_url,
        headers=prepend_accept_header(
            [(HTTP_HEADERS.user_agent, settings.device_user_agent), (IDS.protocol_version_header, IDS.bag_version)]
        ),
        body=None,
    )
    what = "Apple's list of addresses"
    signed = parse_model(read_plist_reply(reply, what=what), model_class=ServerBag, what=what)
    verify_server_bag(signed, trusted_roots=trusted_roots, now=now)
    return parse_model(load_plist(signed.bag, what=what), model_class=ServiceAddresses, what=what)


def verify_server_bag(signed: ServerBag, *, trusted_roots: Sequence[x509.Certificate], now: float) -> None:
    # Apple puts the certificate that signed the list first, and the one its root signed last.
    certificates = [x509.load_der_x509_certificate(der) for der in reversed(signed.certificates_der)]
    verify_certificate_chain(certificates, roots=trusted_roots)
    moment = datetime.fromtimestamp(now, UTC)
    for certificate in certificates:
        if not certificate.not_valid_before_utc <= moment <= certificate.not_valid_after_utc:
            raise ProtocolError(f"the certificate {certificate.subject.rfc4514_string()} is out of date")
    verify_signature(signed.bag, signature=signed.signature, certificate=certificates[-1])


def build_push_headers(push: PushIdentity, *, bag_key: str, body: bytes) -> list[tuple[str, str]]:
    """The headers that prove a request comes from our push connection."""
    names = IDS.header_names
    signed = sign_ids_request(push.key, bag_key=bag_key, body=body, push_token=push.token)
    return [
        (names.push_token, encode_base64(push.token)),
        (names.push_certificate, encode_base64(push.certificate_der)),
        (names.push_nonce, encode_base64(signed.nonce)),
        (names.push_signature, encode_base64(signed.signature)),
    ]


def build_authentication_headers(
    authentication: IDSIdentity, *, user_id: str, bag_key: str, body: bytes, push_token: bytes
) -> list[tuple[str, str]]:
    """The headers that prove a request comes from the account."""
    names = IDS.header_names
    signed = sign_ids_request(authentication.key, bag_key=bag_key, body=body, push_token=push_token)
    return [
        (names.authentication_user_id, user_id),
        (names.authentication_certificate, encode_base64(authentication.certificate_der)),
        (names.authentication_nonce, encode_base64(signed.nonce)),
        (names.authentication_signature, encode_base64(signed.signature)),
    ]


async def build_baa_headers(
    signer: HardwareSigner, *, bag_key: str, body: bytes, push_token: bytes, time_milliseconds: int
) -> list[tuple[str, str]]:
    """The headers that prove a request comes from Apple hardware. Apple takes the proof in an old and a new form, and
    we send both."""
    chain = await signer.fetch_certificate_chain()
    digest = hashlib.sha256(build_signed_parts(bag_key, body=body, push_token=push_token)).digest()
    time_text = IDS.baa_time_text.format(time_ms=time_milliseconds)
    signed_text = hashlib.sha256(body).hexdigest() + time_text
    old_signature = await signer.sign(digest + struct.pack(">Q", time_milliseconds))
    alternative_signature = await signer.sign(hashlib.sha256(time_text.encode()).digest())
    main_signature = await signer.sign(hashlib.sha256(signed_text.encode()).digest())
    names = IDS.header_names
    return [
        (names.absinthe_baa, IDS.absinthe_baa_value),
        (names.baa_message, encode_base64(digest)),
        (names.baa_signature, f"{encode_base64(old_signature)}:{time_milliseconds}"),
        (names.baa_certificates, encode_base64(chain.leaf_certificate_der + chain.intermediate_certificate_der)),
        (names.modern_version, IDS.baa_version),
        (names.modern_time, str(time_milliseconds)),
        (names.modern_certificate, compress_certificate_chain(chain)),
        (names.modern_signature, encode_base64(main_signature)),
        (names.modern_alternative_signature, encode_base64(alternative_signature)),
        (names.modern_supported, IDS.baa_supported),
        (names.modern_header_source, IDS.baa_header_source),
        (names.device_type, IDS.baa_device_type),
    ]


def compress_certificate_chain(chain: CertificateChain) -> str:
    """Both certificates as PEM, compressed the way the new form wants them."""
    certificates = "\n".join(
        ssl.DER_cert_to_PEM_cert(der).rstrip()
        for der in (chain.leaf_certificate_der, chain.intermediate_certificate_der)
    )
    return encode_base64(
        zlib.compress(certificates.encode(), level=IDS.deflate_level, wbits=IDS.raw_deflate_window_bits)
    )


def build_register_body(
    handle: str,
    *,
    user_id: str,
    device_id: str,
    message_identity: MessageIdentity,
    ngm: NGMIdentity,
    validation_data: bytes,
    settings: Settings,
    now: float,
) -> bytes:
    """The registration: the device, the handle, and the public keys others will write to us with."""
    keys = IDS.keys
    private: dict[str, PlistValue] = {
        **IDS.private_device_integers,
        keys.apple_epoch_seconds: f"{now - IDS.apple_epoch_offset_seconds:.{IDS.apple_epoch_decimals}f}",
        keys.build: settings.os_build,
        keys.platform: IDS.platform_name,
        keys.platform_version: settings.os_version,
        keys.device_uuid: device_id,
    }
    client_data: dict[str, PlistValue] = {
        keys.public_message_identity_key: message_identity.build_public_identity(),
        keys.public_message_identity_version: IDS.identity_version,
        keys.public_message_identity_ngm_version: IDS.ngm_version,
        keys.kt_version: IDS.key_transparency_version,
        keys.ngm_prekey_data: ngm.build_prekey_data(),
        **dict.fromkeys(IDS.supports_capabilities, 1),
    }
    user: dict[str, PlistValue] = {
        keys.user_id: user_id,
        keys.uris: [{keys.uri: handle}],
        keys.client_data: client_data,
        keys.kt_loggable_data: ngm.build_key_transparency_data(),
    }
    capability_name, capability_version = IDS.messenger_capability
    service: dict[str, PlistValue] = {
        keys.capabilities: [
            {keys.flags: IDS.capability_flags, keys.name: capability_name, keys.version: capability_version}
        ],
        keys.service: IDS.madrid_service,
        keys.sub_services: list(IDS.madrid_sub_services),
        keys.users: [user],
    }
    root: dict[str, PlistValue] = {
        keys.hardware_version: settings.hardware_model,
        keys.language: IDS.language,
        keys.retry_count: IDS.retry_count,
        keys.os_version: f"{IDS.platform_name},{settings.os_version},{settings.os_build}",
        keys.software_version: settings.os_build,
        keys.device_name: IDS.device_name,
        keys.validation_data: validation_data,
        keys.private_device_data: private,
        keys.services: [service],
    }
    return gzip.compress(plistlib.dumps(root), compresslevel=IDS.gzip_level, mtime=0)


def parse_authentication_certificate(document: object) -> bytes:
    reply = parse_model(document, model_class=AuthenticationCertificateReply, what="the authenticateDS answer")
    if reply.status != IDS.status_success or reply.certificate is None:
        raise ProtocolError(f"Apple gave us no certificate: status {reply.status}, {reply.alert_body}")
    return reply.certificate


def parse_registration_certificate(document: object) -> bytes:
    """The certificate Apple gave this device. The request, the service and the account must all have gone well."""
    reply = parse_model(document, model_class=RegistrationReply, what="the id-register answer")
    statuses = (reply.status, reply.service_status, reply.account_status)
    if any(status != IDS.status_success for status in statuses) or reply.certificate is None:
        raise ProtocolError(
            f"Apple did not register the device: request status {reply.status}, service status {reply.service_status}, "
            f"account status {reply.account_status}"
        )
    return reply.certificate


class IDSClient:
    """Talks to Apple's identity service, which knows who can be reached at which handle and with which keys."""

    def __init__(self, settings: Settings, *, transport: AppleHTTPS, addresses: ServiceAddresses) -> None:
        self.settings = settings
        self.transport = transport
        self.addresses = addresses

    async def fetch_authentication_certificate(self, session: AppleSession, *, certificate_request_der: bytes) -> bytes:
        """Get a certificate for our key, which then signs the account's requests."""
        keys = IDS.keys
        body = plistlib.dumps(
            {
                keys.authentication_data: {keys.authentication_token: session.authentication_token.get_secret_value()},
                keys.certificate_request: certificate_request_der,
                keys.realm_user_id: session.user_id,
            }
        )
        reply = await self.transport.exchange(
            HTTPMethod.POST,
            url=self.addresses.authenticate_url,
            headers=prepend_accept_header(
                [
                    (HTTP_HEADERS.content_type, IDS.plist_content_type),
                    (IDS.protocol_version_header, IDS.bag_version),
                    (HTTP_HEADERS.user_agent, self.settings.device_user_agent),
                ]
            ),
            body=body,
        )
        return parse_authentication_certificate(read_plist_reply(reply, what="the authenticateDS answer"))

    async def register(
        self,
        body: bytes,
        *,
        user_id: str,
        push: PushIdentity,
        authentication: IDSIdentity,
        signer: HardwareSigner,
        time_milliseconds: int,
    ) -> bytes:
        """Send the registration, signed by the push key, the account's key and your signer, and get this device's
        certificate."""
        bag_key = IDS.bag_key_register
        reply = await self.transport.exchange(
            HTTPMethod.POST,
            url=self.addresses.register_url,
            headers=prepend_accept_header(
                [
                    (HTTP_HEADERS.content_type, IDS.plist_content_type),
                    (HTTP_HEADERS.content_encoding, HTTP_HEADERS.gzip_encoding),
                    (IDS.protocol_version_header, IDS.signed_version),
                    (HTTP_HEADERS.user_agent, self.settings.device_user_agent),
                    *build_push_headers(push, bag_key=bag_key, body=body),
                    *build_authentication_headers(
                        authentication, user_id=user_id, bag_key=bag_key, body=body, push_token=push.token
                    ),
                    *await build_baa_headers(
                        signer, bag_key=bag_key, body=body, push_token=push.token, time_milliseconds=time_milliseconds
                    ),
                ]
            ),
            body=body,
        )
        return parse_registration_certificate(read_plist_reply(reply, what="the id-register answer"))


async def confirm_registration_published(
    registration: Registration, *, push: PushIdentity, settings: Settings, open_courier: CourierOpener
) -> None:
    """Look the handle up as anyone would, and check that Apple lists this device."""
    handle = registration.handle
    courier = await open_courier(push)
    try:
        await courier.send_subscription()
        async with asyncio.timeout(IDS.lookup_timeout_seconds):
            devices = await fetch_published_devices(courier, handle=handle, signer=registration.ids, settings=settings)
    except TimeoutError as error:
        raise AnswerTimeoutError(f"Apple did not answer the lookup of {handle}") from error
    finally:
        await courier.close()
    if all(device.push_token != push.token for device in devices):
        # Apple delivers nothing to this device, so the folder must not look ready.
        (settings.state_directory / SETUP_FILES.registration).unlink()
        raise ProtocolError(
            f"Apple took the registration but lists {len(devices)} other devices for {handle} and not this one. "
            "That happens when it does not accept your signer."
        )


async def fetch_published_devices(
    courier: Courier, *, handle: str, signer: IDSIdentity, settings: Settings
) -> list[Device]:
    guid = messages.generate_message_guid()
    envelope = lookup.build_id_query_envelope(
        [handle], guid=guid, push_token=courier.token, signer=signer, self_handle=handle, settings=settings
    )
    await courier.send_message(topic=COURIER.topic_madrid, payload=envelope)
    while True:
        packet = await courier.read_packet()
        if packet.command == CourierCommand.KEEPALIVE:
            await courier.send_keepalive_ack()
        # We confirm nothing but the answer: Apple delivers the rest again when the client starts.
        if (answer := find_lookup_answer(packet, guid=guid)) is not None:
            await courier.acknowledge(packet)
            return lookup.parse_lookup_reply(answer)


def find_lookup_answer(packet: codec.PackedPacket, *, guid: str) -> messages.Envelope | None:
    if packet.command != CourierCommand.MESSAGE or (envelope := messages.find_envelope(packet)) is None:
        return None
    is_answer = envelope.command == MadridCommand.ID_QUERY_REPLY and envelope.message_guid == guid
    return envelope if is_answer else None
