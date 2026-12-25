from collections.abc import Callable
from datetime import UTC, datetime

from pydantic import Field

from async_imessage.crypto import encode_base64
from async_imessage.models import IMessageModel, StateModel
from async_imessage.provisioning.constants import ADI
from async_imessage.provisioning.device import DeviceIdentity
from async_imessage.provisioning.one_time_password import build_one_time_password


class AnisetteData(IMessageModel):
    """What proves to Apple that one request comes from this device. The password in it lasts thirty seconds."""

    one_time_password: str = Field(repr=False)
    machine_id: str = Field(repr=False)
    routing_info: str
    local_user_uuid: str
    device_id: str
    client_time: str
    client_info: str


class DeviceProvisioning(StateModel):
    """What Apple gave this device when it was provisioned."""

    client_secret: bytes = Field(repr=False)
    metadata: bytes = Field(repr=False)
    machine_identifier: bytes = Field(repr=False)
    routing_info: str


class ProvisionedAnisette:
    """Makes the anisette data of each request from the device's provisioning."""

    def __init__(self, device: DeviceIdentity, *, provisioning: DeviceProvisioning, clock: Callable[[], float]) -> None:
        self.device = device
        self.provisioning = provisioning
        self.clock = clock

    def build_data(self) -> AnisetteData:
        """The data for one request. Ask for a new one each time."""
        unix_seconds = int(self.clock())
        one_time_password = build_one_time_password(
            self.provisioning.metadata,
            client_secret=self.provisioning.client_secret,
            unix_seconds=unix_seconds,
        )
        return AnisetteData(
            one_time_password=encode_base64(one_time_password),
            machine_id=encode_base64(self.provisioning.machine_identifier),
            routing_info=self.provisioning.routing_info,
            local_user_uuid=self.device.local_user_uuid,
            device_id=self.device.unique_device_id,
            client_time=format_client_time(unix_seconds, suffix=ADI.anisette_client_time_suffix),
            client_info=self.device.server_friendly_description,
        )


def format_client_time(unix_seconds: int, *, suffix: str) -> str:
    return datetime.fromtimestamp(unix_seconds, UTC).strftime(ADI.client_time_format) + suffix
