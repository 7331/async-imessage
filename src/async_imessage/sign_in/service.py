import base64
import hmac
import plistlib
from collections.abc import Awaitable, Callable
from http import HTTPMethod

import httpx
import structlog
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from pydantic import SecretStr, ValidationError

from async_imessage.configuration import HTTP_HEADERS
from async_imessage.crypto import encode_base64
from async_imessage.errors import ProtocolError
from async_imessage.http import (
    AppleHTTPS,
    AppleReply,
    PlistDictionary,
    PlistValue,
    parse_model,
    parse_plist_dictionary,
    read_plist_reply,
)
from async_imessage.provisioning.anisette import AnisetteData, ProvisionedAnisette
from async_imessage.provisioning.constants import ANISETTE
from async_imessage.sign_in.constants import GRAND_SLAM, MOBILE_ME, SRP, GrandSlamErrorCode, SRPPasswordProtocol
from async_imessage.sign_in.models import (
    AppleSession,
    CompleteResponse,
    DelegateAnswer,
    GrandSlamEnvelope,
    GrandSlamResponse,
    GrandSlamStatus,
    InitResponse,
    SealedSession,
    SignInSession,
)
from async_imessage.sign_in.srp import SRPClient, encode_minimal

logger = structlog.get_logger(__name__)


def build_client_provided_data(anisette_data: AnisetteData) -> PlistDictionary:
    flags = GRAND_SLAM.client_provided_data
    names = ANISETTE.header_names
    return {
        names.client_time: anisette_data.client_time,
        names.machine_data: anisette_data.one_time_password,
        names.machine_data_m: anisette_data.machine_id,
        names.routing_info: anisette_data.routing_info,
        names.local_user: anisette_data.local_user_uuid,
        names.device_id: anisette_data.device_id,
        names.time_zone: ANISETTE.time_zone,
        names.locale: ANISETTE.locale,
        flags.bootstrap: True,
        flags.icscrec: True,
        flags.pbe: False,
        flags.prkgen: True,
        flags.svct: flags.service,
        flags.locale: ANISETTE.locale,
    }


def build_anisette_headers(anisette_data: AnisetteData) -> list[tuple[str, str]]:
    names = ANISETTE.header_names
    return [
        (names.machine_data_m, anisette_data.machine_id),
        (names.machine_data, anisette_data.one_time_password),
        (names.routing_info, anisette_data.routing_info),
        (names.local_user, anisette_data.local_user_uuid),
        (names.device_id, anisette_data.device_id),
        (names.client_time, anisette_data.client_time),
    ]


def build_sign_in_headers(anisette_data: AnisetteData) -> list[tuple[str, str]]:
    apple = GRAND_SLAM.header_names
    return [
        (HTTP_HEADERS.accept, HTTP_HEADERS.accept_everything),
        (HTTP_HEADERS.accept_language, GRAND_SLAM.sign_in_accept_language),
        (HTTP_HEADERS.accept_encoding, HTTP_HEADERS.gzip_encoding),
        (HTTP_HEADERS.user_agent, GRAND_SLAM.user_agent),
        (apple.context_type, GRAND_SLAM.context_type),
        (apple.authentication_type, GRAND_SLAM.authentication_type),
        (apple.client_app_name, GRAND_SLAM.client_app_name),
        (apple.client_bundle_identifier, GRAND_SLAM.client_bundle_identifier),
        (HTTP_HEADERS.client_info, anisette_data.client_info),
        *build_anisette_headers(anisette_data),
        (ANISETTE.header_names.time_zone, ANISETTE.time_zone),
        (ANISETTE.header_names.locale, ANISETTE.locale),
        (HTTP_HEADERS.content_type, GRAND_SLAM.plist_content_type),
    ]


def build_two_factor_headers(anisette_data: AnisetteData, *, identity_token: SecretStr) -> list[tuple[str, str]]:
    return [
        (HTTP_HEADERS.content_type, GRAND_SLAM.plist_content_type),
        (HTTP_HEADERS.accept, GRAND_SLAM.two_factor_accept),
        (HTTP_HEADERS.accept_language, GRAND_SLAM.two_factor_accept_language),
        (HTTP_HEADERS.user_agent, GRAND_SLAM.user_agent),
        (GRAND_SLAM.header_names.two_factor_client_info, anisette_data.client_info),
        *build_anisette_headers(anisette_data),
        (GRAND_SLAM.header_names.identity_header, identity_token.get_secret_value()),
    ]


def build_delegate_sign_in_headers(anisette_data: AnisetteData) -> list[tuple[str, str]]:
    names = ANISETTE.header_names
    return [
        (HTTP_HEADERS.accept, HTTP_HEADERS.accept_everything),
        (HTTP_HEADERS.accept_encoding, HTTP_HEADERS.gzip_encoding),
        (HTTP_HEADERS.user_agent, MOBILE_ME.user_agent),
        (MOBILE_ME.header_names.client_info, anisette_data.client_info),
        (names.device_id, anisette_data.device_id),
        (names.machine_data, anisette_data.one_time_password),
        (names.machine_data_m, anisette_data.machine_id),
        (names.routing_info, anisette_data.routing_info),
        (names.local_user, anisette_data.local_user_uuid),
        (names.client_time, anisette_data.client_time),
        (names.time_zone, ANISETTE.time_zone),
        (names.locale, ANISETTE.locale),
    ]


def build_init_request(email: str, *, client_public_key: bytes, anisette_data: AnisetteData) -> bytes:
    keys = GRAND_SLAM.keys
    request: dict[str, PlistValue] = {
        keys.operation: keys.operation_init,
        keys.username: email,
        keys.protocols: [protocol.value for protocol in SRPPasswordProtocol],
        keys.client_public_key: client_public_key,
        keys.client_provided_data: build_client_provided_data(anisette_data),
    }
    return build_grand_slam_envelope(request)


def build_complete_request(email: str, *, cookie: str, client_proof: bytes, anisette_data: AnisetteData) -> bytes:
    keys = GRAND_SLAM.keys
    request: dict[str, PlistValue] = {
        keys.operation: keys.operation_complete,
        keys.username: email,
        keys.cookie: cookie,
        keys.client_proof: client_proof,
        keys.client_provided_data: build_client_provided_data(anisette_data),
    }
    return build_grand_slam_envelope(request)


def build_grand_slam_envelope(request: dict[str, PlistValue]) -> bytes:
    keys = GRAND_SLAM.keys
    header = {keys.header_version: keys.header_version_value}
    return plistlib.dumps({keys.header: header, keys.request: request})


def build_delegate_sign_in_request(email: str, *, token: str, device_id: str) -> bytes:
    keys = MOBILE_ME.keys
    ids = {keys.protocol_version: MOBILE_ME.ids_protocol_version}
    delegates: dict[str, PlistValue] = {keys.mobileme: {}, keys.private_ids: ids}
    document: dict[str, PlistValue] = {
        keys.apple_id: email,
        keys.client_id: device_id,
        keys.delegates: delegates,
        keys.credential: token,
    }
    return plistlib.dumps(document)


def read_grand_slam_response[Response: GrandSlamResponse](
    reply: AppleReply, *, response_class: type[Response], what: str
) -> Response:
    """Read an answer. When Apple said no, its reason is in the error."""
    status = find_status(reply)
    if httpx.codes.is_error(reply.status) or (status is not None and not status.is_success):
        reason = f"HTTP {reply.status}" if status is None else describe_status(status)
        raise ProtocolError(f"{what}: Apple said no: {reason}")
    envelope = parse_model(parse_plist_dictionary(reply.body, what=what), model_class=GrandSlamEnvelope, what=what)
    return parse_model(envelope.response, model_class=response_class, what=what)


def find_status(reply: AppleReply) -> GrandSlamStatus | None:
    """How Apple says a request went, or `None` when it does not say. Apple puts it in one of three places."""
    try:
        document = parse_plist_dictionary(reply.body, what="the answer")
        envelope = GrandSlamEnvelope.model_validate(document)
        inside = GrandSlamResponse.model_validate(envelope.response or {})
        whole = GrandSlamStatus.model_validate(document)
    except ProtocolError, ValidationError:
        return None
    statuses = (inside.status, envelope.status, whole)
    return next((status for status in statuses if status is not None and status.error_code is not None), None)


def describe_status(status: GrandSlamStatus) -> str:
    hint = GRAND_SLAM.status_hints.get(status.error_code, "not a code we know")
    return f"error {status.error_code} ({hint}): {status.error_message}"


def find_pet_token(header_value: str | None) -> SecretStr | None:
    """The token in Apple's `X-Apple-PE-Token` header, which is base64 of `prefix:token:expiry`."""
    if header_value is None:
        return None
    _, token, _ = base64.b64decode(header_value).decode().split(GRAND_SLAM.keys.identity_separator, 2)
    return SecretStr(token)


def decrypt_session(encrypted: bytes, *, session_key: bytes) -> PlistDictionary:
    encryption = GRAND_SLAM.encryption
    key = hmac.digest(session_key, encryption.key_label, encryption.hmac_algorithm)
    initial_value = hmac.digest(session_key, encryption.iv_label, encryption.hmac_algorithm)[: encryption.iv_bytes]
    decryptor = Cipher(algorithms.AES256(key), modes.CBC(initial_value)).decryptor()
    unpadder = padding.PKCS7(algorithms.AES256.block_size).unpadder()
    padded = decryptor.update(encrypted) + decryptor.finalize()
    return parse_plist_dictionary(unpadder.update(padded) + unpadder.finalize(), what="the decrypted session")


def parse_sign_in_session(
    response: CompleteResponse, *, pet_token: SecretStr | None, session_key: bytes
) -> SignInSession:
    sealed = decrypt_session(response.encrypted_session, session_key=session_key)
    spd = parse_model(sealed, model_class=SealedSession, what="the decrypted session")
    status = response.status
    return SignInSession(
        dsid=spd.dsid,
        adsid=spd.adsid,
        identity_token=build_identity_token(spd.adsid, idms_token=spd.idms_token),
        delegate_token=pet_token or spd.pet_token or spd.icloud_token,
        needs_two_factor=status is not None and status.authentication_action in GRAND_SLAM.two_factor_actions,
    )


def build_identity_token(adsid: SecretStr | None, *, idms_token: SecretStr | None) -> SecretStr | None:
    """The token the two-factor requests carry, when Apple gave us both halves of it."""
    if adsid is None or idms_token is None:
        return None
    account = f"{adsid.get_secret_value()}{GRAND_SLAM.keys.identity_separator}{idms_token.get_secret_value()}"
    return SecretStr(encode_base64(account.encode()))


def parse_apple_session(document: object, *, dsid: str) -> AppleSession:
    answer = parse_model(document, model_class=DelegateAnswer, what="the delegate login answer")
    service = MOBILE_ME.keys.private_ids
    if (delegate := answer.private_ids) is None:
        reason = answer.message or answer.title or f"Apple's answer has no {service} delegate"
        raise ProtocolError(f"the delegate login failed: {reason}")
    if delegate.status != MOBILE_ME.status_success or (data := delegate.service_data) is None:
        raise ProtocolError(f"the {service} delegate failed: status={delegate.status} {delegate.status_message}")
    if (user_id := data.realm_user_id or data.profile_id) is None:
        raise ProtocolError(f"the {service} delegate named no user")
    return AppleSession(dsid=dsid, user_id=user_id, authentication_token=data.authentication_token)


class AppleSignIn:
    """Signs an Apple ID in for iMessage. Use a spare account: Apple blocks accounts that use unofficial clients."""

    def __init__(
        self,
        *,
        anisette: ProvisionedAnisette,
        transport: AppleHTTPS,
        ask_two_factor_code: Callable[[], Awaitable[str]],
        draw_bytes: Callable[[int], bytes],
    ) -> None:
        self.anisette = anisette
        self.transport = transport
        self.ask_two_factor_code = ask_two_factor_code
        self.draw_bytes = draw_bytes

    async def sign_in(self, email: str, *, password: str) -> AppleSession:
        """Prove the password, with a two-factor code when Apple wants one, and get the token iMessage registers with.
        You are asked for the code again as long as Apple says it is wrong."""
        session = await self.prove_password(email, password=password)
        if session.needs_two_factor:
            await self.pass_two_factor(session)
            session = await self.prove_password(email, password=password)
        return await self.sign_in_delegates(email, session=session)

    async def prove_password(self, email: str, *, password: str) -> SignInSession:
        srp = SRPClient(self.draw_bytes(SRP.group_bytes))
        first = self.anisette.build_data()
        reply = await self.transport.exchange(
            HTTPMethod.POST,
            url=GRAND_SLAM.service_url,
            headers=build_sign_in_headers(first),
            body=build_init_request(email, client_public_key=encode_minimal(srp.public_key), anisette_data=first),
        )
        challenge = read_grand_slam_response(reply, response_class=InitResponse, what="the start of the sign-in")
        proof = srp.derive_proofs(
            email,
            password=password,
            salt=challenge.salt,
            iterations=challenge.iterations,
            server_public=challenge.server_public,
            protocol=challenge.protocol,
        )
        second = self.anisette.build_data()
        reply = await self.transport.exchange(
            HTTPMethod.POST,
            url=GRAND_SLAM.service_url,
            headers=build_sign_in_headers(second),
            body=build_complete_request(
                email,
                cookie=challenge.cookie.get_secret_value(),
                client_proof=proof.client_proof,
                anisette_data=second,
            ),
        )
        complete = read_grand_slam_response(reply, response_class=CompleteResponse, what="the end of the sign-in")
        proof.verify_server_proof(complete.server_proof)
        return parse_sign_in_session(
            complete,
            pet_token=find_pet_token(reply.headers.get(GRAND_SLAM.header_names.pet_header)),
            session_key=proof.session_key,
        )

    async def pass_two_factor(self, session: SignInSession) -> None:
        """Have Apple send a code to the account's devices, and send back what you typed."""
        if session.identity_token is None:
            raise ProtocolError("Apple wants a two-factor code but gave no identity token to ask for one with")
        await self.request_two_factor_code(session.identity_token)
        while not await self.submit_two_factor_code(
            await self.ask_two_factor_code(), identity_token=session.identity_token
        ):
            logger.warning("Apple rejected the two-factor code; asking for another")

    async def request_two_factor_code(self, identity_token: SecretStr) -> None:
        reply = await self.transport.exchange(
            HTTPMethod.GET,
            url=GRAND_SLAM.trusted_device_url,
            headers=build_two_factor_headers(self.anisette.build_data(), identity_token=identity_token),
            body=None,
        )
        # Apple answers 401 here although it sent the code.
        if httpx.codes.is_error(reply.status) and reply.status != GRAND_SLAM.trigger_usual_status:
            raise ProtocolError(f"Apple sent no two-factor code: HTTP {reply.status}")

    async def submit_two_factor_code(self, code: str, *, identity_token: SecretStr) -> bool:
        """Send Apple the code. `False` means the code was wrong; anything else that goes wrong raises."""
        cleaned = "".join(code.split())
        if len(cleaned) != GRAND_SLAM.two_factor_code_digits or not cleaned.isdecimal():
            return False
        reply = await self.transport.exchange(
            HTTPMethod.GET,
            url=GRAND_SLAM.validate_code_url,
            headers=[
                *build_two_factor_headers(self.anisette.build_data(), identity_token=identity_token),
                (GRAND_SLAM.header_names.security_code, cleaned),
            ],
            body=None,
        )
        status = find_status(reply)
        if status is None:
            if httpx.codes.is_success(reply.status):
                return True
            raise ProtocolError(f"Apple did not check the two-factor code: HTTP {reply.status}")
        if status.error_code == GrandSlamErrorCode.WRONG_TWO_FACTOR_CODE:
            return False
        if not status.is_success:
            raise ProtocolError(f"Apple did not take the two-factor code: {describe_status(status)}")
        return True

    async def sign_in_delegates(self, email: str, *, session: SignInSession) -> AppleSession:
        """Trade the sign-in for the token iMessage registers with."""
        if (token := session.delegate_token) is None:
            raise ProtocolError("Apple signed the account in but gave no token for the delegate login")
        password = token.get_secret_value()
        account = f"{email}{GRAND_SLAM.keys.identity_separator}{password}".encode()
        anisette_data = self.anisette.build_data()
        reply = await self.transport.exchange(
            HTTPMethod.POST,
            url=MOBILE_ME.login_delegates_url,
            headers=[
                *build_delegate_sign_in_headers(anisette_data),
                (HTTP_HEADERS.authorization, HTTP_HEADERS.basic_scheme + encode_base64(account)),
                # Apple wants the header even when it gave the account no such identifier.
                (MOBILE_ME.header_names.adsid, "" if session.adsid is None else session.adsid.get_secret_value()),
                (HTTP_HEADERS.content_type, MOBILE_ME.plist_content_type),
            ],
            body=build_delegate_sign_in_request(email, token=password, device_id=anisette_data.device_id),
        )
        return parse_apple_session(read_plist_reply(reply, what="the delegate login"), dsid=session.dsid)
