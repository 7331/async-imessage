import asyncio
import shlex
from contextlib import suppress
from typing import Protocol

import httpx
from pydantic import ConfigDict, Field, SecretStr

from async_imessage.configuration import HTTP_HEADERS, Settings
from async_imessage.crypto import encode_base64
from async_imessage.errors import ProtocolError
from async_imessage.models import BASE64_JSON, IMessageModel
from async_imessage.registration.constants import SIGNER


class CertificateChain(IMessageModel):
    """The certificates Apple checks your signer's signatures against."""

    model_config = ConfigDict(**BASE64_JSON)

    leaf_certificate_der: bytes = Field(alias="leaf_der_b64")
    intermediate_certificate_der: bytes = Field(alias="intermediate_der_b64")


class Signature(IMessageModel):
    model_config = ConfigDict(**BASE64_JSON)

    signature_der: bytes = Field(alias="sig_der_b64")


class HardwareSigner(Protocol):
    """A piece of Apple hardware of yours that signs what we send it."""

    async def fetch_certificate_chain(self) -> CertificateChain: ...

    async def sign(self, data: bytes) -> bytes: ...


class SignerCommand:
    """Your signer as a command: `certs` prints its certificates, and `sign <base64>` a signature."""

    def __init__(self, command: str) -> None:
        self.command = command

    async def fetch_certificate_chain(self) -> CertificateChain:
        return CertificateChain.model_validate_json(await self.run_command(SIGNER.certificates_request))

    async def sign(self, data: bytes) -> bytes:
        answer = await self.run_command(SIGNER.sign_request, encode_base64(data))
        return Signature.model_validate_json(answer).signature_der

    async def run_command(self, *arguments: str) -> bytes:
        process = await asyncio.create_subprocess_exec(
            *shlex.split(self.command), *arguments, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        try:
            async with asyncio.timeout(SIGNER.timeout_seconds):
                output, complaint = await process.communicate()
        finally:
            with suppress(ProcessLookupError):
                process.kill()
            await process.wait()
        if process.returncode != 0:
            raise ProtocolError(f"your signer failed: {complaint.decode(errors='replace').strip()}")
        return output


class SignerServer:
    """Your signer as an HTTP server: a GET for its certificates, a POST with the data for a signature."""

    def __init__(self, url: str, *, token: SecretStr | None) -> None:
        self.url = url
        self.token = token

    async def fetch_certificate_chain(self) -> CertificateChain:
        async with self.build_client() as client:
            response = await client.get(SIGNER.certificates_request)
        response.raise_for_status()
        return CertificateChain.model_validate_json(response.content)

    async def sign(self, data: bytes) -> bytes:
        async with self.build_client() as client:
            response = await client.post(SIGNER.sign_request, json={SIGNER.data_key: encode_base64(data)})
        response.raise_for_status()
        return Signature.model_validate_json(response.content).signature_der

    def build_client(self) -> httpx.AsyncClient:
        headers: dict[str, str] = {}
        if self.token is not None:
            headers[HTTP_HEADERS.authorization] = f"{SIGNER.authorization_scheme}{self.token.get_secret_value()}"
        return httpx.AsyncClient(base_url=self.url, headers=headers, trust_env=False, timeout=SIGNER.timeout_seconds)


def build_hardware_signer(settings: Settings) -> HardwareSigner:
    """The signer your settings name. Only a sign-up needs one."""
    match (settings.signer_command, settings.signer_url):
        case (str() as command, None):
            return SignerCommand(command)
        case (None, str() as url):
            return SignerServer(url, token=settings.signer_token)
        case _:
            raise ValueError("set either ASYNC_IMESSAGE_SIGNER_COMMAND or ASYNC_IMESSAGE_SIGNER_URL")
