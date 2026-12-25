import asyncio
import functools
import getpass
from concurrent.futures import ThreadPoolExecutor

import uvloop
from pydantic import BaseModel, Field, FilePath, SecretBytes, SecretStr
from pydantic_settings import CliApp

from async_imessage.configuration import Settings
from async_imessage.courier.client import open_courier
from async_imessage.http import AppleHTTPS
from async_imessage.registration.hardware_signer import build_hardware_signer
from async_imessage.registration.sign_up import SignUpService


class SignUpArguments(BaseModel):
    """Register a new device for iMessage. Use a spare account: Apple blocks accounts that use unofficial clients."""

    email: str = Field(description="the Apple ID to sign in")
    handle: str = Field(description="the email address or phone number people will write to")
    push_certificate: FilePath = Field(description="the push certificate, PEM or DER")
    push_key: FilePath = Field(description="its key, PEM or DER")


async def sign_up(arguments: SignUpArguments, *, password: SecretStr) -> None:
    settings = Settings()
    async with AppleHTTPS(proxy=settings.proxy) as transport:
        service = SignUpService(
            settings,
            transport=transport,
            open_courier=functools.partial(open_courier, proxy=settings.proxy),
            signer=build_hardware_signer(settings),
        )
        await service.sign_up(
            arguments.email,
            password=password,
            push_certificate=arguments.push_certificate.read_bytes(),
            push_key=SecretBytes(arguments.push_key.read_bytes()),
            handle=arguments.handle,
            ask_two_factor_code=ask_two_factor_code,
        )


async def ask_two_factor_code() -> str:
    with ThreadPoolExecutor(thread_name_prefix="two-factor-prompt") as executor:
        return await asyncio.get_running_loop().run_in_executor(executor, input, "The code on your Apple devices: ")


if __name__ == "__main__":
    arguments = CliApp.run(SignUpArguments)
    uvloop.run(sign_up(arguments, password=SecretStr(getpass.getpass())))
