from collections.abc import Awaitable, Mapping
import importlib.resources
import plistlib

import httpx
from pydantic import SecretStr

from async_imessage.models import GrandSlamEnvelope


def load_apple_roots() -> str:
    return importlib.resources.files("async_imessage").joinpath("apple_root_ca.pem").read_text()


def unwrap_proxy(proxy: SecretStr | None) -> str | None:
    return proxy.get_secret_value() or None if proxy is not None else None


class RequestSender:
    """Sends requests that carry sign-in details, and takes those details off every error HTTPX raises."""

    def __init__(self, httpx_client: httpx.AsyncClient) -> None:
        self.httpx_client = httpx_client

    async def get(self, url: str, *, headers: Mapping[str, str]) -> httpx.Response:
        return await self.receive_reply(self.httpx_client.get(url, headers=headers))

    async def post(
        self, url: str, *, headers: Mapping[str, str], content: bytes | None = None, json: object = None
    ) -> httpx.Response:
        return await self.receive_reply(self.httpx_client.post(url, headers=headers, content=content, json=json))

    async def receive_reply(self, call: Awaitable[httpx.Response]) -> httpx.Response:
        try:
            return await call
        except httpx.RequestError as error:
            # HTTPX quotes a header it cannot send, and that can be the token.
            reason = "the request is not valid HTTP" if type(error) is httpx.LocalProtocolError else str(error)
            failure = type(error)(reason, request=self.strip_request(error.request))
        # Outside the `except` block, so the first error and its request don't stay attached as the context.
        raise failure

    def raise_for_status(self, response: httpx.Response) -> None:
        if not response.is_success:
            request = self.strip_request(response.request)
            httpx.Response(response.status_code, request=request).raise_for_status()

    def read_grand_slam_response(self, response: httpx.Response) -> dict[str, object]:
        self.raise_for_status(response)
        envelope = GrandSlamEnvelope.model_validate(plistlib.loads(response.content))
        if envelope.status is not None and envelope.status.error_code not in (None, 0):
            raise RuntimeError(
                f"GrandSlam rejected request: {envelope.status.error_code} {envelope.status.error_message}"
            )
        return envelope.response

    def strip_request(self, request: httpx.Request) -> httpx.Request:
        """Only the method and address: the headers, body, query and user info can hold tokens."""
        return httpx.Request(request.method, request.url.copy_with(userinfo=b"", query=None, fragment=None))
