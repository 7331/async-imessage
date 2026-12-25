import fcntl
from pathlib import Path
from typing import IO

from pydantic import Field

from async_imessage.configuration import STATE_FILE, STATE_FILE_PERMISSIONS
from async_imessage.errors import ProtocolError
from async_imessage.models import Device, StateModel
from async_imessage.state_files import find_model, write_model
from async_imessage.tetra.session import TetraSessions


class StoredState(StateModel):
    """What the client keeps between runs: the devices of each handle, the sessions by push token, and the last messages
    it gave you."""

    devices: dict[str, tuple[Device, ...]] = Field(default_factory=dict)
    sessions: dict[bytes, TetraSessions] = Field(default_factory=dict)
    delivered_guids: tuple[str, ...] = ()


class StateStore:
    """The client's file in the state folder, and the lock that keeps a second client out."""

    def __init__(self, directory: Path) -> None:
        self.path = directory / STATE_FILE.name
        self.lock_path = directory / STATE_FILE.lock_name

    def load(self) -> StoredState:
        return find_model(self.path, model_class=StoredState) or StoredState()

    def save(self, state: StoredState) -> None:
        write_model(self.path, model=state)

    def acquire_lock(self) -> IO[str]:
        """Lock the folder until you close the file. Two clients on one folder would use the same keys twice."""
        self.lock_path.parent.mkdir(mode=STATE_FILE_PERMISSIONS.directory_mode, parents=True, exist_ok=True)
        handle = self.lock_path.open("a")
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            handle.close()
            raise ProtocolError(f"another async-imessage process is already using {self.lock_path.parent}") from error
        return handle
