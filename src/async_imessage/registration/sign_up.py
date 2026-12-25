import secrets
import time
from collections.abc import Awaitable, Callable, Sequence

import structlog
from cryptography import x509
from pydantic import SecretBytes, SecretStr

from async_imessage.configuration import SETUP_FILES, Settings
from async_imessage.courier.client import CourierOpener
from async_imessage.courier.messages import normalize_handle
from async_imessage.http import AppleHTTPS, load_apple_root_certificates
from async_imessage.provisioning.anisette import DeviceProvisioning, ProvisionedAnisette
from async_imessage.provisioning.constants import ANISETTE
from async_imessage.provisioning.device import DeviceIdentity, load_or_create_device_identity
from async_imessage.provisioning.service import ProvisioningSession
from async_imessage.registration.certificates import (
    build_certificate_request_der,
    encode_pkcs1_der,
    generate_registration_key,
)
from async_imessage.registration.constants import IDS
from async_imessage.registration.hardware_signer import HardwareSigner
from async_imessage.registration.identity import (
    IDSIdentity,
    PushIdentity,
    Registration,
    load_or_create_message_identity,
    load_or_create_ngm_identity,
    parse_push_identity,
)
from async_imessage.registration.service import (
    IDSClient,
    build_register_body,
    confirm_registration_published,
    fetch_service_addresses,
)
from async_imessage.sign_in.service import AppleSignIn
from async_imessage.state_files import find_model, write_model
from async_imessage.validation.service import NACProvider

logger = structlog.get_logger(__name__)


class SignUpService:
    """Registers a new device for iMessage and leaves a state folder the client can start from. Run it again on the same
    folder and the device keeps its keys. Use a spare account: Apple blocks accounts that use unofficial clients."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: AppleHTTPS,
        open_courier: CourierOpener,
        signer: HardwareSigner,
        trusted_roots: Sequence[x509.Certificate] | None = None,
        clock: Callable[[], float] = time.time,
        draw_bytes: Callable[[int], bytes] = secrets.token_bytes,
    ) -> None:
        self.settings = settings
        self.transport = transport
        self.open_courier = open_courier
        self.signer = signer
        self.trusted_roots = trusted_roots or load_apple_root_certificates()
        self.clock = clock
        self.draw_bytes = draw_bytes

    async def sign_up(
        self,
        email: str,
        *,
        password: SecretStr,
        push_certificate: bytes,
        push_key: SecretBytes,
        handle: str,
        ask_two_factor_code: Callable[[], Awaitable[str]],
    ) -> None:
        """Run the whole sign-up. It takes one two-factor code, so we first check what can go wrong on your side."""
        directory = self.settings.state_directory
        handle = normalize_handle(handle)
        push_draft = parse_push_identity(push_certificate, key=push_key.get_secret_value())
        await self.signer.fetch_certificate_chain()
        device = load_or_create_device_identity(directory, settings=self.settings)
        sign_in = AppleSignIn(
            anisette=await self.load_or_provision_anisette(device),
            transport=self.transport,
            ask_two_factor_code=ask_two_factor_code,
            draw_bytes=self.draw_bytes,
        )
        session = await sign_in.sign_in(email, password=password.get_secret_value())
        addresses = await fetch_service_addresses(
            self.transport, settings=self.settings, trusted_roots=self.trusted_roots, now=self.clock()
        )
        ids = IDSClient(self.settings, transport=self.transport, addresses=addresses)
        key = generate_registration_key()
        account_certificate = await ids.fetch_authentication_certificate(
            session, certificate_request_der=build_certificate_request_der(key, user_id=session.user_id)
        )
        push = await self.import_push_identity(push_draft)
        validation = NACProvider(
            self.settings, transport=self.transport, trusted_roots=self.trusted_roots, draw_bytes=self.draw_bytes
        )
        validation_data = await validation.generate_validation_data()
        authentication = IDSIdentity(key_der=encode_pkcs1_der(key), certificate_der=account_certificate)
        now = self.clock()
        user_id = f"{IDS.user_id_prefix}{session.dsid}"
        body = build_register_body(
            handle,
            user_id=user_id,
            device_id=device.unique_device_id,
            message_identity=load_or_create_message_identity(directory),
            ngm=load_or_create_ngm_identity(directory),
            validation_data=validation_data,
            settings=self.settings,
            now=now,
        )
        device_certificate = await ids.register(
            body,
            user_id=user_id,
            push=push,
            authentication=authentication,
            signer=self.signer,
            time_milliseconds=int(now * IDS.milliseconds_per_second),
        )
        registration = Registration(
            handle=handle, ids=authentication.model_copy(update={"certificate_der": device_certificate})
        )
        write_model(directory / SETUP_FILES.registration, model=registration)
        await confirm_registration_published(
            registration, push=push, settings=self.settings, open_courier=self.open_courier
        )
        logger.info("signed_up", handle=handle)

    async def load_or_provision_anisette(self, device: DeviceIdentity) -> ProvisionedAnisette:
        path = self.settings.state_directory / ANISETTE.state_file
        if (provisioning := find_model(path, model_class=DeviceProvisioning)) is None:
            session = ProvisioningSession(device, transport=self.transport, clock=self.clock)
            provisioning = await session.provision(draw_bytes=self.draw_bytes)
            write_model(path, model=provisioning)
        return ProvisionedAnisette(device, provisioning=provisioning, clock=self.clock)

    async def import_push_identity(self, push: PushIdentity) -> PushIdentity:
        """Save your push certificate with the token Apple gives it. A certificate we had before keeps its token."""
        path = self.settings.state_directory / SETUP_FILES.push_identity
        saved = find_model(path, model_class=PushIdentity)
        known = saved if saved is not None and saved.certificate_der == push.certificate_der else push
        courier = await self.open_courier(known)
        await courier.close()
        identity = push.model_copy(update={"token": courier.token})
        write_model(path, model=identity)
        return identity
