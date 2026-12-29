import base64

import httpx
from pydantic import SecretStr

from async_imessage.registration.models import CertificateChain, SignatureReply
from async_imessage.request_sender import RequestSender


class SignerServer:
    """HTTP hardware signer exposing `GET /certs` and `POST /sign`."""

    def __init__(self, url: str, *, httpx_client: httpx.AsyncClient, token: SecretStr | None = None) -> None:
        self.url = url.rstrip("/")
        self.sender = RequestSender(httpx_client)
        self.headers = {"Authorization": f"Bearer {token.get_secret_value()}"} if token is not None else {}

    async def fetch_certificate_chain(self) -> CertificateChain:
        response = await self.sender.get(f"{self.url}/certs", headers=self.headers)
        self.sender.raise_for_status(response)
        return CertificateChain.model_validate_json(response.content)

    async def sign(self, data: bytes) -> bytes:
        response = await self.sender.post(
            f"{self.url}/sign", headers=self.headers, json={"data_b64": base64.b64encode(data).decode()}
        )
        self.sender.raise_for_status(response)
        return SignatureReply.model_validate_json(response.content).signature_der
