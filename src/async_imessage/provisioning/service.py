import base64
import plistlib
from collections.abc import Callable
from http import HTTPMethod

from pydantic import AliasPath, Base64Bytes, Field, StrictInt, StrictStr

from async_imessage.configuration import HTTP_HEADERS, WORDS
from async_imessage.crypto import encode_base64
from async_imessage.errors import ProtocolError
from async_imessage.http import (
    AppleHTTPS,
    AppleReply,
    PlistDictionary,
    parse_model,
    prepend_accept_header,
    read_plist_reply,
)
from async_imessage.models import WireModel
from async_imessage.provisioning.anisette import DeviceProvisioning, format_client_time
from async_imessage.provisioning.cipher import (
    ProvisioningRandomness,
    build_cpim,
    build_session_context,
    decrypt_ptm,
    draw_provisioning_randomness,
    encrypt_session_blocks,
    parse_ptm,
    parse_spim,
)
from async_imessage.provisioning.constants import ADI, ADI_CIPHER, ANISETTE
from async_imessage.provisioning.device import DeviceIdentity
from async_imessage.sign_in.models import GrandSlamResponse
from async_imessage.sign_in.service import read_grand_slam_response


class ProvisioningAddresses(WireModel):
    """Where the two provisioning requests go."""

    start_url: StrictStr = Field(validation_alias=AliasPath(ADI.keys.urls, ADI.bag.start))
    finish_url: StrictStr = Field(validation_alias=AliasPath(ADI.keys.urls, ADI.bag.finish))


class StartResponse(GrandSlamResponse):
    """Apple's challenge."""

    spim: Base64Bytes = Field(alias=ADI.keys.spim)


class FinishResponse(GrandSlamResponse):
    """The provisioning itself, encrypted, and the key it can be opened with."""

    ptm: Base64Bytes = Field(alias=ADI.keys.ptm)
    transport_key: Base64Bytes = Field(alias=ADI.keys.tk)
    routing_info: StrictInt | StrictStr = Field(
        default=ANISETTE.default_routing_info, alias=ANISETTE.header_names.routing_info
    )


class ProvisioningSession:
    """Introduces a new device to Apple. Apple accepts each device once."""

    def __init__(self, device: DeviceIdentity, *, transport: AppleHTTPS, clock: Callable[[], float]) -> None:
        self.device = device
        self.transport = transport
        self.clock = clock

    async def provision(self, *, draw_bytes: Callable[[int], bytes]) -> DeviceProvisioning:
        """Answer Apple's challenge, and open what Apple sends back."""
        addresses = await self.fetch_addresses()
        started = await self.post_plist(addresses.start_url, request={})
        start = read_grand_slam_response(started, response_class=StartResponse, what="the start of the provisioning")
        spim = parse_spim(start.spim)
        context = build_session_context(spim.payload)
        randomness = draw_provisioning_randomness(draw_bytes)
        cpim = build_cpim(
            context,
            trailing=spim.trailing,
            dsid=ADI.anonymous_ds_id,
            unix_seconds=int(self.clock()),
            randomness=randomness,
        )
        finished = await self.post_plist(addresses.finish_url, request={ADI.keys.cpim: encode_base64(cpim)})
        finish = read_grand_slam_response(finished, response_class=FinishResponse, what="the end of the provisioning")
        ptm = parse_ptm(finish.ptm)
        key = encrypt_session_blocks(finish.transport_key, context=context, initial_value=None)
        return parse_provisioning(
            decrypt_ptm(ptm.payload, key=key, seed=ptm.seed),
            randomness=randomness,
            routing_info=format_routing_info(finish.routing_info),
        )

    async def fetch_addresses(self) -> ProvisioningAddresses:
        reply = await self.transport.exchange(
            HTTPMethod.GET, url=ADI.lookup_url, headers=self.build_base_headers(), body=None
        )
        what = "Apple's provisioning addresses"
        return parse_model(read_plist_reply(reply, what=what), model_class=ProvisioningAddresses, what=what)

    async def post_plist(self, url: str, *, request: PlistDictionary) -> AppleReply:
        client_time = format_client_time(int(self.clock()), suffix=ADI.provisioning_client_time_suffix)
        return await self.transport.exchange(
            HTTPMethod.POST,
            url=url,
            headers=[*self.build_base_headers(), (ADI.header_names.client_time, client_time)],
            body=plistlib.dumps({ADI.keys.header: {}, ADI.keys.request: request}),
        )

    def build_base_headers(self) -> list[tuple[str, str]]:
        """The headers of all three requests. Apple's own client also calls its plist a form."""
        device_headers = ANISETTE.device_headers
        return prepend_accept_header(
            [
                (HTTP_HEADERS.user_agent, ADI.user_agent),
                (HTTP_HEADERS.content_type, ADI.content_type),
                (HTTP_HEADERS.connection, ADI.connection),
                (device_headers.device_id, self.device.unique_device_id),
                (device_headers.client_info, self.device.server_friendly_description),
                (device_headers.local_user, self.device.local_user_uuid),
                (ADI.header_names.client_app_name, ADI.client_app_name),
            ]
        )


def parse_provisioning(
    plaintext: bytes, *, randomness: ProvisioningRandomness, routing_info: str
) -> DeviceProvisioning:
    """Read what Apple sent back: its metadata behind a length, four bytes we skip, and our first draw, which proves
    the answer is for us."""
    metadata_length = int.from_bytes(plaintext[: WORDS.word_bytes], "big")
    gate_at = metadata_length + ADI_CIPHER.ptm_gate_offset_bytes
    if plaintext[gate_at : gate_at + ADI_CIPHER.client_secret_bytes] != randomness.gate:
        raise ProtocolError("Apple's provisioning answer does not repeat the value we sent")
    return DeviceProvisioning(
        client_secret=randomness.client_secret,
        metadata=plaintext[WORDS.word_bytes : WORDS.word_bytes + metadata_length],
        machine_identifier=randomness.machine_identifier,
        routing_info=routing_info,
    )


def format_routing_info(routing_info: int | str) -> str:
    """Later requests carry the routing info as a decimal number. Apple may send it here as one, or as base64."""
    text = str(routing_info).strip()
    return text if text.isdecimal() else str(int.from_bytes(base64.b64decode(text), "big"))
