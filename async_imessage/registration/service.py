import base64
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
import functools
import gzip
import hashlib
import plistlib
import secrets
import ssl
import struct
import zlib

from cryptography import x509
from cryptography.hazmat import asn1
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, rsa
import httpx
from pydantic import SecretBytes, SecretStr
import structlog

from async_imessage.courier.client import Courier, open_courier
from async_imessage.courier.service import MadridService
from async_imessage.enums import TetraVersion
from async_imessage.models import AccountState, CertifiedKey, DeviceProfile, MessageIdentity, NGMIdentity, PushIdentity
from async_imessage.provisioning.service import ProvisioningService
from async_imessage.registration.command_signer import SignerCommand
from async_imessage.registration.http_signer import SignerServer
from async_imessage.registration.models import (
    AuthenticationCertificateReply,
    CertificateChain,
    PublicMessageIdentity,
    RegistrationReply,
    ServerBag,
    ServiceAddresses,
)
from async_imessage.request_sender import RequestSender
from async_imessage.sign_in.models import AppleSession
from async_imessage.sign_in.service import SignInService
from async_imessage.tetra.enums import (
    KeyTransparencyField,
    PrekeyExtensionField,
    PrekeyField,
    ProtobufWireType,
    PublicDeviceIdentityField,
)
from async_imessage.validation.service import ValidationService

logger = structlog.get_logger(__name__)


class RegistrationService:
    """Provisions, signs in, and registers an Apple device for iMessage."""

    def __init__(
        self,
        *,
        httpx_client: httpx.AsyncClient,
        signer: SignerCommand | SignerServer,
        proxy: str | None = None,
        device_profile: DeviceProfile | None = None,
        courier_opener: Callable[[PushIdentity], Awaitable[Courier]] | None = None,
        draw_bytes: Callable[[int], bytes] = secrets.token_bytes,
    ) -> None:
        self.profile = device_profile or DeviceProfile()
        self.sender = RequestSender(httpx_client)
        self.courier_opener = courier_opener or functools.partial(open_courier, proxy=proxy)
        self.signer = signer
        self.draw_bytes = draw_bytes
        self.madrid = MadridService()
        self.user_agent = self.madrid.format_user_agent(self.profile)

    async def sign_up(
        self,
        email: str,
        *,
        password: SecretStr,
        push_certificate: bytes,
        push_key: SecretBytes,
        handle: str,
        ask_two_factor_code: Callable[[], Awaitable[str]],
        existing: AccountState | None = None,
    ) -> AccountState:
        handle = self.madrid.normalize_handle(handle)
        push_draft = self.parse_push_identity(push_certificate, key=push_key.get_secret_value())
        chain = await self.signer.fetch_certificate_chain()

        provisioning_service = ProvisioningService(httpx_client=self.sender.httpx_client)
        device = existing.device if existing else provisioning_service.create_device_identity(self.profile)
        if existing:
            provisioning = existing.provisioning
        else:
            provisioning = await provisioning_service.provision(device, draw_bytes=self.draw_bytes)

        sign_in = SignInService(
            build_anisette_data=lambda: provisioning_service.build_anisette_data(device, provisioning=provisioning),
            httpx_client=self.sender.httpx_client,
            ask_two_factor_code=ask_two_factor_code,
            draw_bytes=self.draw_bytes,
        )
        session = await sign_in.sign_in(email, password=password)
        addresses = await self.fetch_service_addresses()

        key = rsa.generate_private_key(65537, 2048)
        account_certificate = await self.fetch_authentication_certificate(
            addresses.authenticate_url, session=session, key=key
        )
        known_push = (
            existing.push if existing and existing.push.certificate_der == push_draft.certificate_der else push_draft
        )
        courier = await self.courier_opener(known_push)
        await courier.aclose()
        push = PushIdentity(certificate_der=push_draft.certificate_der, key_der=push_draft.key_der, token=courier.token)

        validation_data = await ValidationService(
            httpx_client=self.sender.httpx_client, os_build=self.profile.os_build, draw_bytes=self.draw_bytes
        ).generate_validation_data()

        ngm = existing.ngm_identity if existing else self.create_ngm_identity()
        message_identity = existing.message_identity if existing else self.create_message_identity()
        key_der = key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        )
        authentication = CertifiedKey(key_der=key_der, certificate_der=account_certificate)
        now = datetime.now(UTC).timestamp()
        user_id = f"D:{session.dsid}"
        body = self.build_register_body(
            handle,
            user_id=user_id,
            unique_device_id=device.unique_device_id,
            message_identity=message_identity,
            ngm=ngm,
            validation_data=validation_data,
            now=now,
        )
        device_certificate = await self.register(
            addresses.register_url,
            body=body,
            user_id=user_id,
            push=push,
            authentication=authentication,
            chain=chain,
            time_milliseconds=int(now * 1000),
        )
        ids = CertifiedKey(key_der=key_der, certificate_der=device_certificate)
        logger.info("signed_up", handle=handle)
        return AccountState(
            handle=handle,
            device=device,
            provisioning=provisioning,
            ngm_identity=ngm,
            message_identity=message_identity,
            push=push,
            ids=ids,
        )

    async def fetch_service_addresses(self) -> ServiceAddresses:
        response = await self.sender.get(
            "https://init.ess.apple.com/WebObjects/VCInit.woa/wa/getBag?ix=3",
            headers={"Accept": "*/*", "User-Agent": self.user_agent, "x-protocol-version": "1630"},
        )
        self.sender.raise_for_status(response)
        signed = ServerBag.model_validate(plistlib.loads(response.content))
        return ServiceAddresses.model_validate(plistlib.loads(signed.bag))

    async def fetch_authentication_certificate(
        self, url: str, *, session: AppleSession, key: rsa.RSAPrivateKey
    ) -> bytes:
        common_name = hashlib.sha1(session.user_id.encode(), usedforsecurity=False).hexdigest()
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, common_name)]))
            .sign(key, hashes.SHA256())
            .public_bytes(serialization.Encoding.DER)
        )
        response = await self.sender.post(
            url,
            headers={
                "Accept": "*/*",
                "Content-Type": "application/x-apple-plist",
                "x-protocol-version": "1630",
                "User-Agent": self.user_agent,
            },
            content=plistlib.dumps(
                {
                    "authentication-data": {"auth-token": session.authentication_token.get_secret_value()},
                    "csr": csr,
                    "realm-user-id": session.user_id,
                }
            ),
        )
        self.sender.raise_for_status(response)
        reply = AuthenticationCertificateReply.model_validate(plistlib.loads(response.content))
        if reply.status != 0 or reply.certificate is None:
            raise RuntimeError(f"authenticateDS failed: status {reply.status}, {reply.alert_body}")
        return reply.certificate

    async def register(
        self,
        url: str,
        *,
        body: bytes,
        user_id: str,
        push: PushIdentity,
        authentication: CertifiedKey,
        chain: CertificateChain,
        time_milliseconds: int,
    ) -> bytes:
        bag_key = "id-register"
        push_nonce, push_sig = self.madrid.sign_ids_request(
            push.key_der, bag_key=bag_key, body=body, push_token=push.token
        )
        auth_nonce, auth_sig = self.madrid.sign_ids_request(
            authentication.key_der, bag_key=bag_key, body=body, push_token=push.token
        )

        parts = (bag_key.encode(), b"", body, push.token)
        digest = hashlib.sha256(b"".join(struct.pack(">I", len(part)) + part for part in parts)).digest()
        time_text = f"|x-apple-baa-time={time_milliseconds}|x-apple-baa-version=1"
        old_sig = await self.signer.sign(digest + struct.pack(">Q", time_milliseconds))
        alt_sig = await self.signer.sign(hashlib.sha256(time_text.encode()).digest())
        main_sig = await self.signer.sign(
            hashlib.sha256((hashlib.sha256(body).hexdigest() + time_text).encode()).digest()
        )
        certificates = (chain.leaf_certificate_der, chain.intermediate_certificate_der)
        pem_chain = "\n".join(ssl.DER_cert_to_PEM_cert(der).rstrip() for der in certificates)
        compressed_chain = base64.b64encode(zlib.compress(pem_chain.encode(), level=6, wbits=-15)).decode()

        response = await self.sender.post(
            url,
            headers={
                "Accept": "*/*",
                "Content-Type": "application/x-apple-plist",
                "Content-Encoding": "gzip",
                "x-protocol-version": "1640",
                "User-Agent": self.user_agent,
                "x-push-token": base64.b64encode(push.token).decode(),
                "x-push-cert": base64.b64encode(push.certificate_der).decode(),
                "x-push-nonce": base64.b64encode(push_nonce).decode(),
                "x-push-sig": base64.b64encode(push_sig).decode(),
                "x-auth-user-id-0": user_id,
                "x-auth-cert-0": base64.b64encode(authentication.certificate_der).decode(),
                "x-auth-nonce-0": base64.b64encode(auth_nonce).decode(),
                "x-auth-sig-0": base64.b64encode(auth_sig).decode(),
                "absinthe-baa": "true",
                "baa-message": base64.b64encode(digest).decode(),
                "baa-signature": f"{base64.b64encode(old_sig).decode()}:{time_milliseconds}",
                "baa-certs": base64.b64encode(b"".join(certificates)).decode(),
                "x-apple-baa-version": "1",
                "x-apple-baa-time": str(time_milliseconds),
                "x-apple-baa-cert": compressed_chain,
                "x-apple-baa-sig": base64.b64encode(main_sig).decode(),
                "x-apple-baa-sig-alt": base64.b64encode(alt_sig).decode(),
                "x-apple-baa-supported": "1",
                "x-apple-baa-header-source": "0",
                "x-apple-i-device-type": "1",
            },
            content=body,
        )
        self.sender.raise_for_status(response)
        reply = RegistrationReply.model_validate(plistlib.loads(response.content))
        if (reply.status, reply.service_status, reply.account_status) != (0, 0, 0) or reply.certificate is None:
            raise RuntimeError(
                f"id-register failed: request={reply.status}, service={reply.service_status}, "
                f"account={reply.account_status}"
            )
        return reply.certificate

    def build_register_body(
        self,
        handle: str,
        *,
        user_id: str,
        unique_device_id: str,
        message_identity: MessageIdentity,
        ngm: NGMIdentity,
        validation_data: bytes,
        now: float,
    ) -> bytes:
        signing_key = (
            ec.derive_private_key(int.from_bytes(message_identity.signing_key, "big"), self.madrid.tetra.CURVE)
            .public_key()
            .public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        )
        encryption_key = (
            serialization.load_der_private_key(message_identity.encryption_key_der, password=None)
            .public_key()
            .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
        )
        public_message_identity = asn1.encode_der(
            PublicMessageIdentity(
                signing_key=struct.pack(">H", len(signing_key)) + signing_key,
                encryption_key=struct.pack(">H", len(encryption_key)) + encryption_key,
            )
        )
        capabilities = (
            "supports-ack-v1",
            "supports-activity-sharing-v1",
            "supports-animoji-v2",
            "supports-autoloopvideo-v1",
            "supports-balloons",
            "supports-be-v1",
            "supports-certified-delivery-version-v1",
            "supports-edit",
            "supports-emoji-tapbacks",
            "supports-full-screen-moments-v1",
            "supports-hdr-video-v1",
            "supports-hybrid-groups-v1",
            "supports-impact-effects-v1",
            "supports-inline-attachments",
            "supports-keep-receipts",
            "supports-location-sharing",
            "supports-manatee-for-nicknames",
            "supports-media-v2",
            "supports-original-timestamp-v1",
            "supports-photos-extension-v1",
            "supports-photos-extension-v2",
            "supports-protobuf-payload-data-v2",
            "supports-send-later",
            "supports-stick-moji-backs",
            "supports-typing",
            "supports-unsend",
            "supports-update-attachments-v1",
        )
        client_data: dict[str, object] = {
            "public-message-identity-key": public_message_identity,
            "public-message-identity-version": 2,
            "public-message-identity-ngm-version": 13,
            "kt-version": 5,
            "public-message-ngm-device-prekey-data-key": self.build_prekey_data(ngm),
            **dict.fromkeys(capabilities, 1),
        }
        root = {
            "hardware-version": self.profile.hardware_model,
            "language": "en-US",
            "retry-count": 0,
            "os-version": f"macOS,{self.profile.os_version},{self.profile.os_build}",
            "software-version": self.profile.os_build,
            "device-name": "MacBook Pro",
            "validation-data": validation_data,
            "private-device-data": {
                **dict.fromkeys(("ap", "dt", "gt", "h", "ktf", "m", "p", "s", "t", "v"), 1),
                "ktv": 120,
                "d": f"{now - 978_307_200.0:.6f}",
                "pb": self.profile.os_build,
                "pn": "macOS",
                "pv": self.profile.os_version,
                "u": unique_device_id,
            },
            "services": [
                {
                    "capabilities": [{"flags": 1, "name": "Messenger", "version": 1}],
                    "service": "com.apple.madrid",
                    "sub-services": [
                        "com.apple.private.alloy.gelato",
                        "com.apple.private.alloy.biz",
                        "com.apple.private.alloy.askto",
                        "com.apple.madrid.lite",
                        "com.apple.private.alloy.sms",
                        "com.apple.private.alloy.safetymonitor.ownaccount",
                        "com.apple.private.alloy.safetymonitor",
                    ],
                    "users": [
                        {
                            "user-id": user_id,
                            "uris": [{"uri": handle}],
                            "client-data": client_data,
                            "kt-loggable-data": self.build_key_transparency_data(ngm),
                        }
                    ],
                }
            ],
        }
        return gzip.compress(plistlib.dumps(root), compresslevel=6, mtime=0)

    def create_ngm_identity(self) -> NGMIdentity:
        return NGMIdentity(
            device_private_key=self.madrid.tetra.generate_private_key(),
            prekey_private_key=self.madrid.tetra.generate_private_key(),
            kem_seed=mlkem.MLKEM1024PrivateKey.generate().private_bytes_raw(),
            prekey_timestamp=datetime.now(UTC).timestamp(),
        )

    def create_message_identity(self) -> MessageIdentity:
        encryption_key = rsa.generate_private_key(65537, 1280)
        return MessageIdentity(
            signing_key=self.madrid.tetra.generate_private_key(),
            encryption_key_der=encryption_key.private_bytes(
                serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
            ),
        )

    def parse_push_identity(self, certificate: bytes, *, key: bytes) -> PushIdentity:
        cert_loader = (
            x509.load_pem_x509_certificate
            if b"-----BEGIN CERTIFICATE-----" in certificate
            else x509.load_der_x509_certificate
        )
        key_loader = serialization.load_pem_private_key if b"-----BEGIN" in key else serialization.load_der_private_key
        certificate_der = cert_loader(certificate).public_bytes(serialization.Encoding.DER)
        key_der = key_loader(key, password=None).private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        )
        return PushIdentity(certificate_der=certificate_der, key_der=key_der)

    def build_prekey_data(self, identity: NGMIdentity) -> bytes:
        tetra = self.madrid.tetra
        ecdh_prekey = tetra.public_key_bytes(identity.prekey_private_key)
        kem_prekey = mlkem.MLKEM1024PrivateKey.from_seed_bytes(identity.kem_seed).public_key().public_bytes_raw()
        timestamp = struct.pack("<d", identity.prekey_timestamp)
        ecdh_signature = tetra.sign(
            b"NGMPrekeySignature" + ecdh_prekey + timestamp, private_key=identity.device_private_key
        )
        registration_signature = tetra.sign(
            b"com.apple.Tetra.Registration"
            + kem_prekey
            + ecdh_prekey
            + timestamp
            + struct.pack("<I", TetraVersion.IOS_18),
            private_key=identity.device_private_key,
        )
        extension = tetra.protobuf.encode_field(
            PrekeyExtensionField.KEM_PREKEY, value=kem_prekey
        ) + tetra.protobuf.encode_field(PrekeyExtensionField.REGISTRATION_SIGNATURE, value=registration_signature)
        timestamp_field = (
            tetra.protobuf.encode_varint((PrekeyField.PREKEY_TIMESTAMP << 3) | ProtobufWireType.FIXED64) + timestamp
        )
        return b"".join(
            (
                tetra.protobuf.encode_field(PrekeyField.ECDH_PREKEY, value=ecdh_prekey),
                tetra.protobuf.encode_field(PrekeyField.ECDH_SIGNATURE, value=ecdh_signature),
                timestamp_field,
                tetra.protobuf.encode_field(PrekeyField.EXTENSION, value=extension),
            )
        )

    def build_key_transparency_data(self, identity: NGMIdentity) -> bytes:
        tetra = self.madrid.tetra
        device_identity = tetra.protobuf.encode_field(
            PublicDeviceIdentityField.DEVICE_PUBLIC_KEY,
            value=tetra.public_key_bytes(identity.device_private_key),
        ) + tetra.protobuf.encode_field(PublicDeviceIdentityField.TETRA_VERSION, value=TetraVersion.IOS_18)
        return b"".join(
            (
                tetra.protobuf.encode_field(KeyTransparencyField.DEVICE_IDENTITY, value=device_identity),
                tetra.protobuf.encode_field(KeyTransparencyField.NGM_VERSION, value=13),
                tetra.protobuf.encode_field(KeyTransparencyField.KEY_TRANSPARENCY_VERSION, value=5),
            )
        )
