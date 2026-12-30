from collections.abc import Awaitable, Mapping
import importlib.resources
import plistlib
import ssl

import httpx

from async_imessage.models import GrandSlamEnvelope, GrandSlamStatus


def load_apple_roots() -> str:
    return importlib.resources.files("async_imessage").joinpath("apple_root_ca.pem").read_text()


def open_httpx_client(
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    proxy: str | None = None,
    timeout_seconds: float = 30.0,
) -> httpx.AsyncClient:
    """Open an `httpx.AsyncClient` with Apple's bundled root certificates and optional proxy."""
    if proxy is not None and not proxy.strip():
        raise ValueError("proxy URL must not be empty")
    mounts: dict[str, httpx.AsyncBaseTransport] = {}
    if transport is None:
        apple_roots = load_apple_roots()
        default_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        default_context.load_default_certs()
        default_context.load_verify_locations(cadata=apple_roots)
        transport = httpx.AsyncHTTPTransport(verify=default_context, proxy=proxy)

        apple_only = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        apple_only.load_verify_locations(cadata=apple_roots)
        mounts["https://gsa.apple.com"] = httpx.AsyncHTTPTransport(verify=apple_only, proxy=proxy)
    client = httpx.AsyncClient(transport=transport, mounts=mounts, trust_env=False, timeout=timeout_seconds)
    client.headers.clear()
    return client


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

    def format_grand_slam_status(self, status: GrandSlamStatus) -> str:
        parts = [str(status.error_code)]
        if status.error_message:
            parts.append(status.error_message)
        if status.authentication_action:
            parts.append(f"[au={status.authentication_action}]")
        if status.error_description and status.error_description != status.error_message:
            parts.append(f"({status.error_description})")
        return " ".join(parts)

    def read_grand_slam_response(self, response: httpx.Response) -> dict[str, object]:
        self.raise_for_status(response)
        envelope = GrandSlamEnvelope.model_validate(plistlib.loads(response.content))
        if envelope.status is not None and envelope.status.error_code not in (None, 0):
            raise RuntimeError(f"GrandSlam rejected request: {self.format_grand_slam_status(envelope.status)}")
        return envelope.response

    def strip_request(self, request: httpx.Request) -> httpx.Request:
        """Only the method and address: the headers, body, query and user info can hold tokens."""
        return httpx.Request(request.method, request.url.copy_with(userinfo=b"", query=None, fragment=None))
