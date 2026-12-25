import functools
import importlib.resources
import plistlib
import ssl
import zlib
from collections.abc import Sequence
from http import HTTPMethod
from typing import Self
from xml.parsers.expat import ExpatError

import httpx
from cryptography import x509
from pydantic import BaseModel, ConfigDict, HttpUrl, Secret, ValidationError

from async_imessage.configuration import APPLE_HTTPS, APPLE_ROOT_CERTIFICATES, GZIP_MAGIC, HTTP_HEADERS, PLIST
from async_imessage.errors import ProtocolError

type PlistValue = dict[str, PlistValue] | list[PlistValue] | bytes | bool | int | float | str
type PlistDictionary = dict[str, PlistValue]


def parse_plist_dictionary(raw: bytes, *, what: str) -> PlistDictionary:
    """Apple sends a plist as binary, as XML, or as a bare `<dict>` with nothing around it."""
    if raw.startswith(PLIST.binary_start):
        value = load_plist(raw, what=what)
    else:
        text = raw.lstrip(PLIST.leading_whitespace).rstrip(PLIST.trailing_ignored)
        if text.startswith((PLIST.document_start, PLIST.plist_start)):
            value = load_plist(text, what=what)
        else:
            value = load_plist(PLIST.fragment_prologue + text + PLIST.fragment_epilogue, what=what)
    match value:
        case dict() as dictionary:
            return dictionary
        case _:
            raise ProtocolError(f"{what} is a plist whose root is not a dictionary")


def load_plist(data: bytes, *, what: str) -> object:
    """The library's two readers fail in different ways, so we make it one."""
    try:
        return plistlib.loads(data)
    except (ValueError, plistlib.InvalidFileException, ExpatError) as error:
        raise ProtocolError(f"{what} is not a plist: {error}") from error


class AppleReply(BaseModel, frozen=True):
    """One answer, unpacked."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    status: int
    headers: httpx.Headers
    body: bytes


def decode_gzip(data: bytes) -> bytes:
    """The data unpacked, or as it is when nobody gzipped it. We stop at the limit, so a small answer cannot unpack into
    one that fills the memory."""
    if not data.startswith(GZIP_MAGIC):
        return data
    inflater = zlib.decompressobj(APPLE_HTTPS.gzip_window_bits)
    inflated = inflater.decompress(data, APPLE_HTTPS.maximum_body_bytes)
    if not inflater.eof:
        raise ProtocolError(f"a gzipped answer is cut short or over {APPLE_HTTPS.maximum_body_bytes} bytes")
    return inflated


def read_plist_reply(reply: AppleReply, *, what: str) -> object:
    """The plist in an answer. With a status of 400 or more there is none worth reading."""
    if httpx.codes.is_error(reply.status):
        raise ProtocolError(f"{what}: Apple answered HTTP {reply.status}")
    return load_plist(reply.body, what=what)


def parse_model[Model: BaseModel](document: object, *, model_class: type[Model], what: str) -> Model:
    """What Apple sent as a model. The error names what Apple sent, which the library cannot know."""
    try:
        return model_class.model_validate(document)
    except ValidationError as error:
        raise ProtocolError(f"{what} is not shaped the way Apple sends it: {error}") from error


class AppleHTTPS:
    """Sends requests to Apple with exactly the headers we give, in their order. Besides the system's certificates it
    trusts Apple's own, and for the sign-in host nothing but Apple's."""

    def __init__(
        self, *, transport: httpx.AsyncBaseTransport | None = None, proxy: Secret[HttpUrl] | None = None
    ) -> None:
        mounts: dict[str, httpx.AsyncBaseTransport] = {}
        if transport is None:
            transport = build_transport(build_apple_and_system_roots_context(), proxy=proxy)
            mounts[APPLE_HTTPS.sign_in_host] = build_transport(build_apple_roots_context(), proxy=proxy)
        self.client = httpx.AsyncClient(
            transport=transport, mounts=mounts, trust_env=False, timeout=APPLE_HTTPS.request_timeout_seconds
        )
        # The library adds headers of its own, and Apple would see them.
        self.client.headers.clear()

    async def __aenter__(self) -> Self:
        await self.client.__aenter__()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.client.aclose()

    async def exchange(
        self, method: HTTPMethod, *, url: str, headers: Sequence[tuple[str, str]], body: bytes | None
    ) -> AppleReply:
        received = bytearray()
        async with self.client.stream(method, url, headers=list(headers), content=body) as response:
            async for chunk in response.aiter_raw():
                received += chunk
                if len(received) > APPLE_HTTPS.maximum_body_bytes:
                    raise ProtocolError(f"{url} answered more than {APPLE_HTTPS.maximum_body_bytes} bytes")
        return AppleReply(status=response.status_code, headers=response.headers, body=decode_gzip(bytes(received)))


def build_transport(context: ssl.SSLContext, *, proxy: Secret[HttpUrl] | None) -> httpx.AsyncHTTPTransport:
    return httpx.AsyncHTTPTransport(verify=context, proxy=None if proxy is None else str(proxy.get_secret_value()))


def build_apple_roots_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=load_apple_roots())
    return context


def build_apple_and_system_roots_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    context.load_verify_locations(cadata=load_apple_roots())
    return context


@functools.cache
def load_apple_roots() -> str:
    return importlib.resources.files("async_imessage").joinpath(APPLE_ROOT_CERTIFICATES).read_text()


def load_apple_root_certificates() -> list[x509.Certificate]:
    return x509.load_pem_x509_certificates(load_apple_roots().encode())


def prepend_accept_header(headers: Sequence[tuple[str, str]]) -> list[tuple[str, str]]:
    return [(HTTP_HEADERS.accept, HTTP_HEADERS.accept_everything), *headers]
