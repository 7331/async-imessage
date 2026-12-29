from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="ASYNC_IMESSAGE_", env_ignore_empty=True, extra="ignore", hide_input_in_errors=True
    )

    proxy: SecretStr | None = None
    os_version: str = "13.4.1"
    os_build: str = "22F82"
    hardware_model: str = "MacBookPro18,3"


def build_user_agent(settings: Settings) -> str:
    return f"[macOS,{settings.os_version},{settings.os_build},{settings.hardware_model}]"
