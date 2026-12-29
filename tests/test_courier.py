import asyncio
import base64
import unittest

from pydantic import SecretStr
from python_socks import ProxyError

from async_imessage.courier.client import open_courier
from async_imessage.courier.codec import PackedCodec
from tests.certificates import create_push_identity


class PackedCodecTests(unittest.TestCase):
    def test_apple_points_back_at_what_it_sent_before(self) -> None:
        codec = PackedCodec(2)
        codec.decode_attributes(b"\x41\x01a\x42\x01b\x52key\x01c")
        self.assertEqual(codec.decode_attributes(b"\x81\x00\x82\x01\xa0\x00"), ((1, b"c"), (2, b"b"), (b"key", b"c")))


class CourierProxyTests(unittest.IsolatedAsyncioTestCase):
    async def test_proxy_receives_connect_and_basic_auth(self) -> None:
        requests: list[bytes] = []

        async def turn_away(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            requests.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            await writer.drain()
            writer.close()

        async with await asyncio.start_server(turn_away, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            proxy = SecretStr(f"http://me:p%40ss@127.0.0.1:{port}")
            with self.assertRaisesRegex(ProxyError, "407") as caught:
                await open_courier(create_push_identity(), proxy=proxy)
            self.assertNotIn("p%40ss", str(caught.exception))
        self.assertIn(b"courier.push.apple.com:443 HTTP/1.1\r\n", requests[0])
        self.assertIn(base64.b64encode(b"me:p@ss"), requests[0])

    async def test_bad_proxy_url_holds_no_credentials(self) -> None:
        proxy = SecretStr("ftp://secret-user:secret-pass@127.0.0.1:8080")
        with self.assertRaises(ValueError) as caught:
            await open_courier(create_push_identity(), proxy=proxy)
        self.assertNotIn("secret-", str(caught.exception))
