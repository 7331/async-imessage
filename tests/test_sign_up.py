import asyncio
import base64
import gzip
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
import httpx
from pydantic import Base64Bytes, BaseModel, SecretBytes, SecretStr
from pydantic_core import to_json

from async_imessage.client import IMessageClient
from async_imessage.models import AccountState, DeviceProvisioning
from async_imessage.provisioning.one_time_password import OneTimePasswordCipher
from async_imessage.registration.command_signer import SignerCommand
from async_imessage.registration.http_signer import SignerServer
from async_imessage.registration.models import ServerBag
from async_imessage.registration.service import RegistrationService
from async_imessage.request_sender import open_httpx_client
from tests.certificates import create_push_identity, generate_key, issue_certificate
from tests.stand_in_apple import StandInApple

START_OF_2026 = 1_767_225_600


class Answer(BaseModel):
    path: str
    status: int
    headers: dict[str, str]
    body: Base64Bytes


class Recording(BaseModel):
    answers: list[Answer]
    random: list[Base64Bytes]
    validation_root: Base64Bytes
    provisioning: DeviceProvisioning
    one_time_password: Base64Bytes
    validation_data: Base64Bytes


def load_recording() -> Recording:
    return Recording.model_validate_json((Path(__file__).parent / "fixtures" / "sign_up.json").read_bytes())


def build_server_bag(*certificates: x509.Certificate) -> ServerBag:
    host = "https://identity.ess.apple.com"
    bag = plistlib.dumps({"id-authenticate-ds-id": f"{host}/authenticate", "id-register": f"{host}/register"})
    return ServerBag.model_validate(
        {
            "bag": bag,
            "signature": generate_key().sign(bag, padding.PKCS1v15(), hashes.SHA256()),
            "certs": [certificate.public_bytes(serialization.Encoding.DER) for certificate in certificates],
        }
    )


def build_plist_response(document: dict[str, object]) -> httpx.Response:
    return httpx.Response(200, stream=httpx.ByteStream(plistlib.dumps(document)))


class AppleWebsite:
    def __init__(self, recording: Recording, *, apple: StandInApple) -> None:
        self.recording = recording
        self.apple = apple
        self.failing_endpoint: str | None = None
        self.connection_error: type[httpx.TransportError] | None = None
        self.registrations: list[dict[str, object]] = []
        self.requests: list[httpx.Request] = []

    def answer(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        match request.url.path.rsplit("/", 1)[-1]:
            case endpoint if endpoint == self.failing_endpoint:
                if self.connection_error is not None:
                    raise self.connection_error("no answer")
                return httpx.Response(
                    500, headers={"Set-Cookie": "apple-cookie"}, stream=httpx.ByteStream(b"apple-reply")
                )
            case "getBag":
                bag = build_server_bag(issue_certificate("Apple", issuer="root", is_authority=False))
                return build_plist_response(bag.model_dump(by_alias=True))
            case "authenticate":
                return build_plist_response({"status": 0, "cert": b"account certificate"})
            case "register":
                return self.register(request)
        answer = self.recording.answers.pop(0)
        assert request.url.path == answer.path
        return httpx.Response(answer.status, headers=answer.headers, stream=httpx.ByteStream(answer.body))

    def register(self, request: httpx.Request) -> httpx.Response:
        registration = plistlib.loads(gzip.decompress(request.content))
        self.registrations.append(registration)
        [user] = registration["services"][0]["users"]
        self.apple.devices.clear()
        self.apple.list_device(
            user["uris"][0]["uri"],
            push_token=base64.b64decode(request.headers["x-push-token"]),
            client_data=user["client-data"],
            identity=user["kt-loggable-data"],
        )
        users = [{"status": 0, "cert": b"device certificate"}]
        return build_plist_response({"status": 0, "services": [{"status": 0, "users": users}]})


def read_all_text(error: httpx.HTTPError) -> str:
    """All text reachable from the error, as an error reporter that keeps whole objects would store it."""
    text: list[str] = []
    seen: list[object] = []
    waiting: list[object] = [error, *error.args]
    while waiting:
        value = waiting.pop()
        if any(value is other for other in seen):
            continue
        seen.append(value)
        match value:
            case str():
                text.append(value)
            case bytes():
                text.append(value.decode("latin-1"))
            case dict():
                waiting.extend((*value.keys(), *value.values()))
            case list() | tuple():
                waiting.extend(value)
            case BaseException():
                waiting.extend((*vars(value).values(), *value.args, value.__cause__, value.__context__))
            case _:
                waiting.extend(getattr(value, "__dict__", {}).values())
    return "\n".join(text)


def create_signer(directory: Path) -> SignerCommand:
    answer = {"leaf_der_b64": "bGVhZg==", "intermediate_der_b64": "aW50ZXJtZWRpYXRl", "sig_der_b64": "c2lnbmF0dXJl"}
    signer = directory / "signer.py"
    signer.write_text(f"print({to_json(answer).decode()!r})")
    return SignerCommand(f"{sys.executable} {signer}")


async def run_sign_up(
    website: AppleWebsite, *, signer: SignerCommand, existing: AccountState | None = None
) -> AccountState:
    recording = website.recording
    push = create_push_identity()
    codes = iter(("000000", "12 34 56"))

    async def ask_two_factor_code() -> str:
        return next(codes)

    async with open_httpx_client(transport=httpx.MockTransport(website.answer)) as httpx_client:
        service = RegistrationService(
            httpx_client=httpx_client,
            courier_opener=website.apple.open_courier,
            signer=signer,
            draw_bytes=lambda _: recording.random.pop(0),
        )
        return await service.sign_up(
            "twofactor@example.com",
            password=SecretStr("correct-horse-battery"),
            push_certificate=push.certificate_der,
            push_key=SecretBytes(push.key_der),
            handle="alice@example.com",
            ask_two_factor_code=ask_two_factor_code,
            existing=existing,
        )


class SignUpTests(unittest.IsolatedAsyncioTestCase):
    async def test_sign_up_produces_account_state_the_client_starts_from(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            async with StandInApple() as apple:
                website = AppleWebsite(load_recording(), apple=apple)
                account = await run_sign_up(website, signer=create_signer(Path(directory)))
                self.assertEqual(account.provisioning, website.recording.provisioning)
                self.assertEqual(website.registrations[0]["validation-data"], website.recording.validation_data)
                restored = AccountState.model_validate_json(account.model_dump_json())
                async with IMessageClient(restored, courier_opener=apple.open_courier) as client:
                    self.assertEqual(client.handle, "mailto:alice@example.com")

    async def test_second_sign_up_keeps_the_device_and_its_messages(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            signer = create_signer(Path(directory))
            async with StandInApple() as apple:
                first = await run_sign_up(AppleWebsite(load_recording(), apple=apple), signer=signer)
                apple.deliver(first.push.token, envelope={"c": 130, "sP": "mailto:bob@example.com"})
                recording = load_recording()
                del recording.answers[:3], recording.random[:5]
                second = await run_sign_up(AppleWebsite(recording, apple=apple), signer=signer, existing=first)
                self.assertEqual((second.ngm_identity, second.push), (first.ngm_identity, first.push))
                self.assertEqual(len(apple.unconfirmed[first.push.token]), 1)

    async def test_failing_signer_stops_before_apple(self) -> None:
        async with StandInApple() as apple:
            website = AppleWebsite(load_recording(), apple=apple)
            with self.assertRaisesRegex(RuntimeError, "your signer failed"):
                await run_sign_up(website, signer=SignerCommand("false"))
            self.assertFalse(website.requests)

    async def test_busy_apple_is_not_treated_as_wrong_code(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            recording = load_recording()
            recording.answers[6] = Answer(path=recording.answers[6].path, status=429, headers={}, body=b"")
            async with StandInApple() as apple:
                with self.assertRaisesRegex(RuntimeError, "429"):
                    await run_sign_up(AppleWebsite(recording, apple=apple), signer=create_signer(Path(directory)))

    async def test_grand_slam_error_surfaces_auth_action_and_description(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            recording = load_recording()
            status = {"ec": -22410, "em": "try again", "au": "trustedDeviceSecondaryAuth", "ed": "rate limited"}
            body = base64.b64encode(plistlib.dumps({"Response": {"Status": status}}))
            recording.answers[3] = Answer(path=recording.answers[3].path, status=200, headers={}, body=body)
            async with StandInApple() as apple:
                with self.assertRaises(RuntimeError) as caught:
                    await run_sign_up(AppleWebsite(recording, apple=apple), signer=create_signer(Path(directory)))
            message = str(caught.exception)
            self.assertIn("-22410", message)
            self.assertIn("[au=trustedDeviceSecondaryAuth]", message)
            self.assertIn("(rate limited)", message)

    async def test_error_from_apple_holds_no_sign_in_details(self) -> None:
        for endpoint in ("lookup", "GsService2", "loginDelegates", "getBag", "authenticate", "register"):
            with self.subTest(endpoint=endpoint), tempfile.TemporaryDirectory() as directory:
                async with StandInApple() as apple:
                    website = AppleWebsite(load_recording(), apple=apple)
                    website.failing_endpoint = endpoint
                    with self.assertRaisesRegex(httpx.HTTPStatusError, "500") as caught:
                        await run_sign_up(website, signer=create_signer(Path(directory)))
                failed = website.requests[-1]
                self.assertTrue(failed.url.path.endswith(endpoint))
                self.assertEqual(caught.exception.request.url.path, failed.url.path)
                held = read_all_text(caught.exception)
                sent = [value for value in failed.headers.values() if len(value) > 8 and value != failed.url.host]
                for secret in (*sent, failed.content.decode("latin-1"), "apple-cookie", "apple-reply"):
                    if secret:
                        self.assertNotIn(secret, held)

    async def test_lost_connection_to_apple_holds_no_sign_in_details(self) -> None:
        endpoints = ("lookup", "midStartProvisioning", "midFinishProvisioning", "GsService2", "trusteddevice")
        endpoints += ("validate", "loginDelegates", "getBag", "authenticate", "cert-1.0.plist")
        endpoints += ("initializeValidation", "register")
        for endpoint in endpoints:
            with self.subTest(endpoint=endpoint), tempfile.TemporaryDirectory() as directory:
                async with StandInApple() as apple:
                    website = AppleWebsite(load_recording(), apple=apple)
                    website.failing_endpoint = endpoint
                    website.connection_error = httpx.ConnectTimeout
                    with self.assertRaisesRegex(httpx.ConnectTimeout, "no answer") as caught:
                        await run_sign_up(website, signer=create_signer(Path(directory)))
                failed = website.requests[-1]
                self.assertEqual(caught.exception.request.url.path, failed.url.path)
                held = read_all_text(caught.exception)
                sent = [value for value in failed.headers.values() if len(value) > 8 and value != failed.url.host]
                for secret in (*sent, failed.content.decode("latin-1")):
                    if secret:
                        self.assertNotIn(secret, held)

    async def test_lost_connection_to_signer_holds_no_token(self) -> None:
        def lose_connection(request: httpx.Request) -> httpx.Response:
            token = request.headers["Authorization"]
            raise httpx.ReadTimeout("no answer") from ValueError(token)

        async with httpx.AsyncClient(transport=httpx.MockTransport(lose_connection)) as httpx_client:
            for signer in (
                SignerServer("https://signer.example.com", httpx_client=httpx_client, token=SecretStr("secret-token")),
                SignerServer("https://user:secret-password@signer.example.com", httpx_client=httpx_client),
            ):
                for call in (signer.fetch_certificate_chain(), signer.sign(b"digest")):
                    with self.assertRaisesRegex(httpx.ReadTimeout, "no answer") as caught:
                        await call
                    self.assertNotIn("secret-", read_all_text(caught.exception))

    async def test_token_that_is_not_a_valid_header_is_not_printed(self) -> None:
        async with await asyncio.start_server(lambda _, writer: writer.close(), "127.0.0.1", 0) as server:
            host, port = server.sockets[0].getsockname()
            async with httpx.AsyncClient() as httpx_client:
                signer = SignerServer(
                    f"http://{host}:{port}", httpx_client=httpx_client, token=SecretStr("secret-token\n")
                )
                with self.assertRaises(httpx.LocalProtocolError) as caught:
                    await signer.sign(b"digest")
                self.assertNotIn("secret-", read_all_text(caught.exception))

    async def test_error_from_signer_holds_no_token(self) -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda _: httpx.Response(503))) as httpx_client:
            for signer in (
                SignerServer("https://signer.example.com", httpx_client=httpx_client, token=SecretStr("secret-token")),
                SignerServer("https://user:secret-password@signer.example.com", httpx_client=httpx_client),
            ):
                for call in (signer.fetch_certificate_chain(), signer.sign(b"digest")):
                    with self.assertRaisesRegex(httpx.HTTPStatusError, "503") as caught:
                        await call
                    self.assertNotIn("secret-", read_all_text(caught.exception))


class OneTimePasswordTests(unittest.TestCase):
    def test_one_time_password_matches_recording(self) -> None:
        recording = load_recording()
        password = OneTimePasswordCipher().build_one_time_password(
            recording.provisioning.metadata,
            client_secret=recording.provisioning.client_secret,
            unix_seconds=START_OF_2026 + 60,
        )
        self.assertEqual(password, recording.one_time_password)
