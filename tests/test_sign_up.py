import base64
import gzip
import itertools
import plistlib
import sys
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from pydantic import Base64Bytes, BaseModel, SecretBytes, SecretStr
from pydantic_core import to_json

from async_imessage.client import IMessageClient
from async_imessage.configuration import Settings
from async_imessage.errors import ProtocolError
from async_imessage.http import AppleHTTPS
from async_imessage.provisioning.anisette import DeviceProvisioning
from async_imessage.provisioning.one_time_password import build_one_time_password
from async_imessage.registration.hardware_signer import build_hardware_signer
from async_imessage.registration.identity import load_setup_state
from async_imessage.registration.models import ServerBag
from async_imessage.registration.service import verify_server_bag
from async_imessage.registration.sign_up import SignUpService
from async_imessage.state_files import read_model
from tests.certificates import create_push_identity, generate_key, issue_certificate
from tests.stand_in_apple import StandInApple

START_OF_2026 = 1_767_225_600
ROOT = issue_certificate("root", issuer="root", is_authority=True)


class Answer(BaseModel):
    path: str
    status: int
    headers: dict[str, str]
    body: Base64Bytes


class Recording(BaseModel):
    """What Apple's side answered to one sign-up, the random numbers we drew, and what must come out."""

    answers: list[Answer]
    random: list[Base64Bytes]
    validation_root: Base64Bytes
    provisioning: DeviceProvisioning
    one_time_password: Base64Bytes
    validation_data: Base64Bytes


def load_recording() -> Recording:
    return Recording.model_validate_json((Path(__file__).parent / "fixtures" / "sign_up.json").read_bytes())


def build_server_bag(*certificates: x509.Certificate) -> ServerBag:
    """Apple's address list, signed by the first certificate."""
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
    """Gives the recorded answers in their order, and registers devices with the stand-in Apple."""

    def __init__(self, recording: Recording, *, apple: StandInApple) -> None:
        self.recording = recording
        self.apple = apple
        self.registrations: list[dict[str, object]] = []
        self.requests: list[httpx.Request] = []

    def answer(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        match request.url.path.rsplit("/", 1)[-1]:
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


def create_settings(directory: Path) -> Settings:
    """Settings with a signer that always gives the same answer."""
    answer = {"leaf_der_b64": "bGVhZg==", "intermediate_der_b64": "aW50ZXJtZWRpYXRl", "sig_der_b64": "c2lnbmF0dXJl"}
    signer = directory / "signer.py"
    signer.write_text(f"print({to_json(answer).decode()!r})")
    return Settings(state_directory=directory / "state", signer_command=f"{sys.executable} {signer}")


async def sign_up(website: AppleWebsite, *, settings: Settings) -> None:
    recording = website.recording
    push = create_push_identity()
    codes = iter(("000000", "12 34 56"))
    seconds = itertools.count(START_OF_2026)

    async def ask_two_factor_code() -> str:
        return next(codes)

    async with AppleHTTPS(transport=httpx.MockTransport(website.answer)) as transport:
        service = SignUpService(
            settings,
            transport=transport,
            open_courier=website.apple.open_courier,
            signer=build_hardware_signer(settings),
            trusted_roots=[ROOT, x509.load_der_x509_certificate(recording.validation_root)],
            clock=lambda: next(seconds),
            draw_bytes=lambda _: recording.random.pop(0),
        )
        await service.sign_up(
            "twofactor@example.com",
            password=SecretStr("correct-horse-battery"),
            push_certificate=push.certificate_der,
            push_key=SecretBytes(push.key_der),
            handle="alice@example.com",
            ask_two_factor_code=ask_two_factor_code,
        )


async def test_a_sign_up_leaves_a_folder_the_client_starts_from(apple: StandInApple, tmp_path: Path) -> None:
    website = AppleWebsite(load_recording(), apple=apple)
    settings = create_settings(tmp_path)
    await sign_up(website, settings=settings)
    provisioning = read_model(settings.state_directory / "provisioning.json", model_class=DeviceProvisioning)
    assert provisioning == website.recording.provisioning
    assert website.registrations[0]["validation-data"] == website.recording.validation_data
    # The files hold keys, so nobody else may read them.
    assert {path.stat().st_mode & 0o777 for path in settings.state_directory.iterdir()} == {0o600}
    async with IMessageClient(settings, open_courier=apple.open_courier) as client:
        assert client.handle == "mailto:alice@example.com"


async def test_a_second_sign_up_keeps_the_device_and_its_messages(apple: StandInApple, tmp_path: Path) -> None:
    settings = create_settings(tmp_path)
    await sign_up(AppleWebsite(load_recording(), apple=apple), settings=settings)
    before = load_setup_state(settings.state_directory)
    apple.deliver(before.push.token, envelope={"c": 130, "sP": "mailto:bob@example.com"})
    recording = load_recording()
    # The device is known to Apple by now, so this one starts at the sign-in.
    del recording.answers[:3], recording.random[:5]
    await sign_up(AppleWebsite(recording, apple=apple), settings=settings)
    after = load_setup_state(settings.state_directory)
    assert (after.identity, after.push) == (before.identity, before.push)
    assert len(apple.unconfirmed[before.push.token]) == 1


async def test_a_signer_that_fails_stops_the_sign_up_before_apple(apple: StandInApple, tmp_path: Path) -> None:
    website = AppleWebsite(load_recording(), apple=apple)
    with pytest.raises(ProtocolError, match="your signer failed"):
        await sign_up(website, settings=Settings(state_directory=tmp_path, signer_command="false"))
    assert not website.requests


async def test_a_busy_apple_is_not_a_wrong_code(apple: StandInApple, tmp_path: Path) -> None:
    recording = load_recording()
    recording.answers[6] = Answer(path=recording.answers[6].path, status=429, headers={}, body=b"")
    with pytest.raises(ProtocolError, match="429"):
        await sign_up(AppleWebsite(recording, apple=apple), settings=create_settings(tmp_path))


def test_the_one_time_password_is_the_recorded_one() -> None:
    recording = load_recording()
    password = build_one_time_password(
        recording.provisioning.metadata,
        client_secret=recording.provisioning.client_secret,
        unix_seconds=START_OF_2026 + 60,
    )
    assert password == recording.one_time_password


def test_only_apple_can_sign_the_address_list() -> None:
    leaf = issue_certificate("Apple", issuer="root", is_authority=False)
    bag = build_server_bag(leaf)
    verify_server_bag(bag, trusted_roots=[ROOT], now=START_OF_2026)
    with pytest.raises(InvalidSignature):
        verify_server_bag(bag.model_copy(update={"bag": b"other"}), trusted_roots=[ROOT], now=START_OF_2026)
    for stranger, now in (
        (build_server_bag(issue_certificate("Apple", issuer="somebody", is_authority=False)), START_OF_2026),
        (build_server_bag(issue_certificate("other", issuer="Apple", is_authority=False), leaf), START_OF_2026),
        (bag, 0),
    ):
        with pytest.raises(ProtocolError):
            verify_server_bag(stranger, trusted_roots=[ROOT], now=now)
