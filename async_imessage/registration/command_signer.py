import asyncio
import base64
from contextlib import suppress
import shlex

from async_imessage.registration.models import CertificateChain, SignatureReply


class SignerCommand:
    """Subprocess hardware signer invoked as `<command> certs` and `<command> sign <base64>`."""

    def __init__(self, command: str, *, timeout_seconds: float = 60.0) -> None:
        self.command = command
        self.timeout_seconds = timeout_seconds

    async def fetch_certificate_chain(self) -> CertificateChain:
        return CertificateChain.model_validate_json(await self.run_command("certs"))

    async def sign(self, data: bytes) -> bytes:
        output = await self.run_command("sign", base64.b64encode(data).decode())
        return SignatureReply.model_validate_json(output).signature_der

    async def run_command(self, *arguments: str) -> bytes:
        process = await asyncio.create_subprocess_exec(
            *shlex.split(self.command), *arguments, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        try:
            async with asyncio.timeout(self.timeout_seconds):
                output, complaint = await process.communicate()
        finally:
            with suppress(ProcessLookupError):
                process.kill()
            await process.wait()
        if process.returncode != 0:
            raise RuntimeError(f"your signer failed: {complaint.decode(errors='replace').strip()}")
        return output
