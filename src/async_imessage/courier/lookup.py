import gzip
import plistlib

from pydantic import AliasChoices, AliasPath, Field

from async_imessage.configuration import HTTP_HEADERS, Settings
from async_imessage.courier import messages
from async_imessage.courier.constants import ID_QUERY, MADRID
from async_imessage.courier.enums import MadridCommand
from async_imessage.crypto import encode_base64
from async_imessage.errors import ProtocolError, UnsupportedDeviceError
from async_imessage.http import decode_gzip, load_plist, parse_model
from async_imessage.models import Device, TetraPrekeyBundle, WireModel
from async_imessage.registration.certificates import sign_ids_request
from async_imessage.registration.constants import IDS
from async_imessage.registration.identity import IDSIdentity
from async_imessage.tetra.session import find_prekey_bundle


def build_id_query_envelope(
    handles: list[str], *, guid: str, push_token: bytes, signer: IDSIdentity, self_handle: str, settings: Settings
) -> bytes:
    """Ask Apple for the devices of these handles. The answer carries the same GUID."""
    body = gzip.compress(plistlib.dumps({IDS.keys.uris: handles}), compresslevel=ID_QUERY.gzip_level, mtime=0)
    keys = MADRID.keys
    return plistlib.dumps(
        {
            keys.message_guid: messages.encode_message_guid(guid),
            keys.body: body,
            keys.command: int(MadridCommand.ID_QUERY),
            keys.content_type: ID_QUERY.content_type,
            keys.headers: build_id_query_headers(
                signer,
                body=body,
                push_token=push_token,
                self_handle=self_handle,
                user_agent=settings.device_user_agent,
            ),
            keys.url: settings.id_query_url,
            keys.version: ID_QUERY.envelope_version,
        },
        fmt=plistlib.FMT_BINARY,
    )


def build_id_query_headers(
    signer: IDSIdentity, *, body: bytes, push_token: bytes, self_handle: str, user_agent: str
) -> dict[str, str]:
    """A lookup is a web request inside a push message, so its headers travel in there with it."""
    signed = sign_ids_request(signer.key, bag_key=ID_QUERY.bag_key, body=body, push_token=push_token)
    headers = ID_QUERY.header_names
    return {
        headers.signature: encode_base64(signed.signature),
        headers.nonce: encode_base64(signed.nonce),
        headers.certificate: encode_base64(signer.certificate_der),
        headers.self_handle: self_handle,
        IDS.header_names.push_token: encode_base64(push_token),
        headers.protocol_version: ID_QUERY.protocol_version,
        headers.user_agent: f"{IDS.lookup_agent_prefix} {user_agent}",
        headers.required_for_message: ID_QUERY.flag_set,
        headers.result_expected: ID_QUERY.flag_set,
        HTTP_HEADERS.content_encoding: HTTP_HEADERS.gzip_encoding,
    }


class LookupIdentity(WireModel):
    """One device in a lookup's reply, under the handle Apple listed it for."""

    push_token: bytes = Field(alias=ID_QUERY.keys.push_token)
    session_token: bytes = Field(default=b"", alias=ID_QUERY.keys.session_token)
    prekey_data: bytes | None = Field(
        default=None, validation_alias=AliasPath(IDS.keys.client_data, IDS.keys.ngm_prekey_data)
    )
    device_identity: bytes | None = Field(
        default=None,
        validation_alias=AliasChoices(
            IDS.keys.kt_loggable_data,
            AliasPath(IDS.keys.client_data, IDS.keys.kt_loggable_data),
            AliasPath(IDS.keys.client_data, IDS.keys.registered_public_data),
        ),
    )


class LookupHandle(WireModel):
    """What Apple found for one handle."""

    identities: tuple[LookupIdentity, ...] = Field(default=(), alias=ID_QUERY.keys.identities)


class LookupReply(WireModel):
    """Apple's answer to a lookup. Apple leaves `results` out when it found nothing."""

    status: int = Field(alias=ID_QUERY.keys.status)
    results: dict[str, LookupHandle] = Field(default_factory=dict, alias=ID_QUERY.keys.results)


def parse_lookup_reply(envelope: messages.Envelope) -> list[Device]:
    if envelope.body is None:
        raise ProtocolError("Apple's answer to a lookup has no body")
    what = "Apple's answer to a lookup"
    reply = parse_model(load_plist(decode_gzip(envelope.body), what=what), model_class=LookupReply, what=what)
    if reply.status != ID_QUERY.success_status:
        raise ProtocolError(f"the lookup failed with status {reply.status}")
    return [
        Device(
            handle=handle,
            push_token=identity.push_token,
            session_token=identity.session_token,
            prekey_bundle=read_prekey_bundle(identity),
        )
        for handle, entry in reply.results.items()
        for identity in entry.identities
    ]


def read_prekey_bundle(identity: LookupIdentity) -> TetraPrekeyBundle | None:
    """The device's PQ3 keys, or `None` when it has none. Keys it did not sign are an error, so nobody can push us back
    to the older encryption."""
    if identity.prekey_data is None or identity.device_identity is None:
        return None
    return find_prekey_bundle(identity.prekey_data, device_identity=identity.device_identity)


def require_pq3(devices: list[Device], *, handles: list[str]) -> None:
    for handle in handles:
        of_handle = [device for device in devices if device.handle == handle]
        if not of_handle:
            raise UnsupportedDeviceError(f"Apple lists no device for {handle}")
        if any(device.prekey_bundle is None for device in of_handle):
            raise UnsupportedDeviceError(f"a device of {handle} does not support PQ3")
