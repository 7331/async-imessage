import secrets
import uuid
from pathlib import Path

from async_imessage.configuration import SETUP_FILES, Settings
from async_imessage.models import IMessageModel
from async_imessage.provisioning.constants import ANISETTE
from async_imessage.state_files import find_model, write_model


class DeviceIdentity(IMessageModel):
    """The device Apple knows this folder as."""

    unique_device_id: str
    server_friendly_description: str
    local_user_uuid: str


def generate_device_identity(settings: Settings) -> DeviceIdentity:
    return DeviceIdentity(
        unique_device_id=str(uuid.uuid4()).upper(),
        server_friendly_description=settings.auth_kit_client_info,
        local_user_uuid=secrets.token_hex(ANISETTE.local_user_bytes).upper(),
    )


def load_or_create_device_identity(directory: Path, *, settings: Settings) -> DeviceIdentity:
    path = directory / SETUP_FILES.device_identity
    if (identity := find_model(path, model_class=DeviceIdentity)) is not None:
        return identity
    identity = generate_device_identity(settings)
    write_model(path, model=identity)
    return identity
