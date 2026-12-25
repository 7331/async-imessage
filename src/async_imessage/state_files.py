import secrets
from pathlib import Path

from pydantic import BaseModel, ValidationError

from async_imessage.configuration import STATE_FILE_PERMISSIONS
from async_imessage.errors import ProtocolError


def find_model[Model: BaseModel](path: Path, *, model_class: type[Model]) -> Model | None:
    """The model a file holds, or `None` when the file is not there."""
    try:
        return model_class.model_validate_json(path.read_bytes())
    except FileNotFoundError:
        return None
    except (OSError, ValidationError) as error:
        raise ProtocolError(f"{path.name} cannot be read as a valid state file: {error}") from error


def read_model[Model: BaseModel](path: Path, *, model_class: type[Model]) -> Model:
    if (model := find_model(path, model_class=model_class)) is None:
        raise ProtocolError(f"{path.name} is missing; run `python -m scripts.sign_up` first")
    return model


def write_model(path: Path, *, model: BaseModel) -> None:
    """Write a file only you can read. A crash on the way leaves the old one as it was."""
    path.parent.mkdir(mode=STATE_FILE_PERMISSIONS.directory_mode, parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(STATE_FILE_PERMISSIONS.temporary_suffix_bytes)}")
    temporary.touch(mode=STATE_FILE_PERMISSIONS.file_mode)
    temporary.write_text(model.model_dump_json())
    temporary.replace(path)
