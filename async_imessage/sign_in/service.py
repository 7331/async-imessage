import base64
from collections.abc import Awaitable, Callable
import hmac
import plistlib
import secrets

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import httpx
from pydantic import SecretStr
import structlog

from async_imessage.models import AnisetteData, IMessageModel
from async_imessage.request_sender import RequestSender
from async_imessage.sign_in.enums import GrandSlamErrorCode, SRPPasswordProtocol, TwoFactorAction
from async_imessage.sign_in.models import (
    AppleSession,
    CompleteResponse,
    DelegateLoginReply,
    InitResponse,
    SealedSession,
    TwoFactorStatusReply,
)
from async_imessage.sign_in.srp import SRP_GROUP_BYTES, SRPClient

logger = structlog.get_logger(__name__)


class SignInSession(IMessageModel):
    dsid: str
    adsid: SecretStr | None
    identity_token: SecretStr | None
    delegate_token: SecretStr | None
    needs_two_factor: bool


class SignInService:
    """Signs an Apple ID in for iMessage via GrandSlam SRP, two-factor auth, and delegate login."""

    def __init__(
        self,
        *,
        build_anisette_data: Callable[[], AnisetteData],
        httpx_client: httpx.AsyncClient,
        ask_two_factor_code: Callable[[], Awaitable[str]],
        draw_bytes: Callable[[int], bytes] = secrets.token_bytes,
    ) -> None:
        self.build_anisette_data = build_anisette_data
        self.sender = RequestSender(httpx_client)
        self.ask_two_factor_code = ask_two_factor_code
        self.draw_bytes = draw_bytes

    async def sign_in(self, email: str, *, password: SecretStr) -> AppleSession:
        session = await self.prove_password(email, password=password)
        if session.needs_two_factor:
            await self.pass_two_factor(session)
            session = await self.prove_password(email, password=password)
        return await self.sign_in_delegates(email, session=session)

    async def prove_password(self, email: str, *, password: SecretStr) -> SignInSession:
        srp = SRPClient(self.draw_bytes(SRP_GROUP_BYTES))
        first = self.build_anisette_data()
        init_response = await self.sender.post(
            "https://gsa.apple.com/grandslam/GsService2",
            headers=self.grand_slam_headers(first),
            content=plistlib.dumps(
                {
                    "Header": {"Version": "1.0.1"},
                    "Request": {
                        "o": "init",
                        "u": email,
                        "ps": [protocol.value for protocol in SRPPasswordProtocol],
                        "A2k": srp.public_key.to_bytes((srp.public_key.bit_length() + 7) // 8, "big"),
                        "cpd": self.build_client_provided_data(first),
                    },
                }
            ),
        )
        challenge = InitResponse.model_validate(self.sender.read_grand_slam_response(init_response))
        client_proof, expected_server_proof, session_key = srp.derive_proofs(
            email,
            password=password.get_secret_value(),
            salt=challenge.salt,
            iterations=challenge.iterations,
            server_public=challenge.server_public,
            protocol=challenge.protocol,
        )
        second = self.build_anisette_data()
        complete_response = await self.sender.post(
            "https://gsa.apple.com/grandslam/GsService2",
            headers=self.grand_slam_headers(second),
            content=plistlib.dumps(
                {
                    "Header": {"Version": "1.0.1"},
                    "Request": {
                        "o": "complete",
                        "u": email,
                        "c": challenge.cookie.get_secret_value(),
                        "M1": client_proof,
                        "cpd": self.build_client_provided_data(second),
                    },
                }
            ),
        )
        complete = CompleteResponse.model_validate(self.sender.read_grand_slam_response(complete_response))
        if not hmac.compare_digest(expected_server_proof, complete.server_proof):
            raise ValueError("server SRP proof M2 does not match")
        pet_header = complete_response.headers.get("X-Apple-PE-Token")
        pet_token = SecretStr(base64.b64decode(pet_header).decode().split(":", 2)[1]) if pet_header else None
        return self.parse_sign_in_session(complete, pet_token=pet_token, session_key=session_key)

    async def pass_two_factor(self, session: SignInSession) -> None:
        if session.identity_token is None:
            raise RuntimeError("Apple requested two-factor auth without returning an identity token")
        trigger_response = await self.sender.get(
            "https://gsa.apple.com/auth/verify/trusteddevice",
            headers=self.two_factor_headers(self.build_anisette_data(), identity_token=session.identity_token),
        )
        trigger_status = 401
        if trigger_response.is_error and trigger_response.status_code != trigger_status:
            raise RuntimeError(f"Apple sent no two-factor code: HTTP {trigger_response.status_code}")
        while not await self.submit_two_factor_code(
            await self.ask_two_factor_code(), identity_token=session.identity_token
        ):
            logger.warning("Apple rejected the two-factor code; asking for another")

    async def submit_two_factor_code(self, code: str, *, identity_token: SecretStr) -> bool:
        response = await self.sender.get(
            "https://gsa.apple.com/grandslam/GsService2/validate",
            headers={
                **self.two_factor_headers(self.build_anisette_data(), identity_token=identity_token),
                "security-code": "".join(code.split()),
            },
        )
        if not response.content:
            if response.is_success:
                return True
            raise RuntimeError(f"Apple did not check the two-factor code: HTTP {response.status_code}")
        reply = TwoFactorStatusReply.model_validate(plistlib.loads(response.content))
        error_code = reply.status.error_code if reply.status else reply.error_code
        error_message = reply.status.error_message if reply.status else reply.error_message
        if error_code == GrandSlamErrorCode.WRONG_TWO_FACTOR_CODE:
            return False
        if error_code not in (None, 0):
            raise RuntimeError(f"Apple rejected the two-factor code: {error_code} {error_message}")
        return True

    async def sign_in_delegates(self, email: str, *, session: SignInSession) -> AppleSession:
        if (token := session.delegate_token) is None:
            raise RuntimeError("Apple signed in without returning a delegate token")
        password = token.get_secret_value()
        account = f"{email}:{password}".encode()
        anisette = self.build_anisette_data()
        document = {
            "apple-id": email,
            "client-id": anisette.unique_device_id,
            "delegates": {"com.apple.mobileme": {}, "com.apple.private.ids": {"protocol-version": "4"}},
            "password": password,
        }
        headers = {
            "Accept": "*/*",
            "Accept-Encoding": "gzip",
            "User-Agent": "com.apple.iCloudHelper/282 CFNetwork/1408.0.4 Darwin/22.5.0",
            **self.anisette_headers(anisette, include_client_info=True),
            "X-Apple-I-TimeZone": "UTC",
            "X-Apple-Locale": "en_US",
            "Authorization": f"Basic {base64.b64encode(account).decode()}",
            "Content-Type": "application/x-plist",
        }
        if session.adsid is not None:
            headers["X-Apple-ADSID"] = session.adsid.get_secret_value()
        response = await self.sender.post(
            "https://setup.icloud.com/setup/iosbuddy/loginDelegates",
            headers=headers,
            content=plistlib.dumps(document),
        )
        self.sender.raise_for_status(response)
        reply = DelegateLoginReply.model_validate(plistlib.loads(response.content))
        if reply.status != 0 or reply.user_id is None or reply.authentication_token is None:
            raise RuntimeError(f"delegate login failed: {reply.status_message or reply.message}")
        return AppleSession(dsid=session.dsid, user_id=reply.user_id, authentication_token=reply.authentication_token)

    def anisette_headers(
        self, anisette: AnisetteData, *, include_client_info: bool, client_info_header: str = "X-Mme-Client-Info"
    ) -> dict[str, str]:
        headers = {
            "X-Apple-I-MD-M": anisette.machine_id,
            "X-Apple-I-MD": anisette.one_time_password,
            "X-Apple-I-MD-RINFO": anisette.routing_info,
            "X-Apple-I-MD-LU": anisette.local_user_uuid,
            "X-Mme-Device-Id": anisette.unique_device_id,
            "X-Apple-I-Client-Time": anisette.client_time,
        }
        if include_client_info:
            headers[client_info_header] = anisette.client_info
        return headers

    def grand_slam_headers(self, anisette: AnisetteData) -> dict[str, str]:
        return {
            "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip",
            "User-Agent": "akd/1.0 CFNetwork/3860.600.21 Darwin/25.5.0",
            "X-Apple-AK-Context-Type": "icloud",
            "X-Apple-I-Auth-Type": "0",
            "X-Apple-Client-App-Name": "AuthKitLoginMac",
            "X-Apple-I-Client-Bundle-Id": "com.apple.iCloudHelper",
            **self.anisette_headers(anisette, include_client_info=True, client_info_header="X-MMe-Client-Info"),
            "X-Apple-I-TimeZone": "UTC",
            "X-Apple-Locale": "en_US",
            "Content-Type": "text/x-xml-plist",
        }

    def two_factor_headers(self, anisette: AnisetteData, *, identity_token: SecretStr) -> dict[str, str]:
        return {
            "Content-Type": "text/x-xml-plist",
            "Accept": "text/x-xml-plist",
            "Accept-Language": "en-us",
            "User-Agent": "akd/1.0 CFNetwork/3860.600.21 Darwin/25.5.0",
            **self.anisette_headers(anisette, include_client_info=True),
            "X-Apple-Identity-Token": identity_token.get_secret_value(),
        }

    def build_client_provided_data(self, anisette: AnisetteData) -> dict[str, object]:
        return {
            **self.anisette_headers(anisette, include_client_info=False),
            "X-Apple-I-TimeZone": "UTC",
            "X-Apple-Locale": "en_US",
            "bootstrap": True,
            "icscrec": True,
            "pbe": False,
            "prkgen": True,
            "svct": "iCloud",
            "loc": "en_US",
        }

    def parse_sign_in_session(
        self, response: CompleteResponse, *, pet_token: SecretStr | None, session_key: bytes
    ) -> SignInSession:
        key = hmac.digest(session_key, b"extra data key:", "sha256")
        initial_value = hmac.digest(session_key, b"extra data iv:", "sha256")[:16]
        decryptor = Cipher(algorithms.AES256(key), modes.CBC(initial_value)).decryptor()
        unpadder = padding.PKCS7(algorithms.AES256.block_size).unpadder()
        padded = decryptor.update(response.encrypted_session) + decryptor.finalize()
        decrypted = unpadder.update(padded) + unpadder.finalize()
        if not decrypted.lstrip().startswith((b"bplist", b"<?xml", b"<plist")):
            decrypted = b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0">' + decrypted + b"</plist>"
        sealed = SealedSession.model_validate(plistlib.loads(decrypted))
        identity_token = None
        if sealed.adsid and sealed.idms_token:
            account = f"{sealed.adsid.get_secret_value()}:{sealed.idms_token.get_secret_value()}".encode()
            identity_token = SecretStr(base64.b64encode(account).decode())
        raw_delegate = pet_token or sealed.pet_token or sealed.icloud_token
        match raw_delegate:
            case bytes() as value:
                delegate_token = SecretStr(value.decode()) if value else None
            case SecretStr() as value:
                delegate_token = value if value.get_secret_value() else None
            case None:
                delegate_token = None
        return SignInSession(
            dsid=str(sealed.dsid),
            adsid=sealed.adsid,
            identity_token=identity_token,
            delegate_token=delegate_token,
            needs_two_factor=response.status is not None
            and response.status.authentication_action in (TwoFactorAction.TRUSTED_DEVICE, TwoFactorAction.SECONDARY),
        )
