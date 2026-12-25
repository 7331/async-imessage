import asyncio
import base64

import pytest
from pydantic import HttpUrl, Secret

from async_imessage.courier.client import Courier, open_courier
from async_imessage.courier.codec import DecodingCache, decode_attributes, encode_packet
from async_imessage.courier.enums import CourierCommand
from async_imessage.errors import CourierError, ProtocolError
from tests.certificates import create_push_identity


def test_apple_points_back_at_what_it_sent_before() -> None:
    cache = DecodingCache(2)
    # Three values to remember, of which the first no longer fits.
    decode_attributes(b"\x41\x01a\x42\x01b\x52key\x01c", cache=cache)
    assert decode_attributes(b"\x81\x00\x82\x01\xa0\x00", cache=cache) == ((1, b"c"), (2, b"b"), (b"key", b"c"))
    with pytest.raises(ProtocolError):
        decode_attributes(b"\x81\x02", cache=cache)


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(b"\x01\x05ab", id="cut short"),
        pytest.param(b"\x01\x3f\xff", id="endless number"),
        pytest.param(b"\x01\xe2", id="unknown kind"),
        pytest.param(b"\x01\x42\xff\xfe", id="not UTF-8"),
        pytest.param(b"\x01\xdf\xff\x7f", id="too many items"),
        pytest.param(b"\x01" + b"\xd1" * 9999, id="too deep"),
    ],
)
def test_a_broken_packet_is_an_error(body: bytes) -> None:
    with pytest.raises(ProtocolError):
        decode_attributes(body, cache=DecodingCache(2))


async def test_a_slow_packet_stays_whole() -> None:
    packet = encode_packet(CourierCommand.MESSAGE, attributes=((3, bytes(300)),))

    async def send_slowly(_: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(packet[:100])
        await asyncio.sleep(0.15)
        writer.write(packet[100:])

    async with await asyncio.start_server(send_slowly, "127.0.0.1", 0) as server:
        reader, writer = await asyncio.open_connection(*server.sockets[0].getsockname())
        courier = Courier(reader, writer=writer, token=b"token", cache_limit=2)
        received = await courier.read_packet_with_keepalives(interval_seconds=0.1)
        assert received.get_field_bytes(3) == bytes(300)
        await courier.close()


async def test_the_proxy_gets_our_password_and_may_turn_us_away() -> None:
    requests: list[bytes] = []

    async def turn_away(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        requests.append(await reader.readuntil(b"\r\n\r\n"))
        writer.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")

    async with await asyncio.start_server(turn_away, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        proxy = Secret(HttpUrl(f"http://me:p%40ss@127.0.0.1:{port}"))
        with pytest.raises(CourierError, match="407") as caught:
            await open_courier(create_push_identity(), proxy=proxy)
    assert b"courier.push.apple.com:443 HTTP/1.1\r\n" in requests[0]
    assert base64.b64encode(b"me:p@ss") in requests[0]
    assert "p@ss" not in str(caught.value)
