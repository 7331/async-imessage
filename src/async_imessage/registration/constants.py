from pydantic import BaseModel


class SignerProtocol(BaseModel, frozen=True):
    """How we ask your hardware signer, as a command or over HTTP."""

    certificates_request: str = "certs"
    sign_request: str = "sign"
    data_key: str = "data_b64"
    authorization_scheme: str = "Bearer "
    timeout_seconds: float = 60.0


class RSAKeyProtocol(BaseModel, frozen=True):
    """The RSA keys we make: one to register with, and one for the encryption Apple used before PQ3."""

    registration_key_bits: int = 2048
    message_key_bits: int = 1280
    public_exponent: int = 65537


class IdentityServiceProtocol(BaseModel, frozen=True):
    """Apple's identity service, which registers devices and lists them for others."""

    bag_url: str = "https://init.ess.apple.com/WebObjects/VCInit.woa/wa/getBag?ix=3"
    bag_key_authenticate_ds: str = "id-authenticate-ds-id"
    bag_key_register: str = "id-register"
    bag_version: str = "1630"
    signed_version: str = "1640"
    allowed_host_suffix: str = ".apple.com"
    plist_content_type: str = "application/x-apple-plist"
    protocol_version_header: str = "x-protocol-version"
    madrid_service: str = "com.apple.madrid"
    madrid_sub_services: tuple[str, ...] = (
        "com.apple.private.alloy.gelato",
        "com.apple.private.alloy.biz",
        "com.apple.private.alloy.askto",
        "com.apple.madrid.lite",
        "com.apple.private.alloy.sms",
        "com.apple.private.alloy.safetymonitor.ownaccount",
        "com.apple.private.alloy.safetymonitor",
    )
    messenger_capability: tuple[str, int] = ("Messenger", 1)
    capability_flags: int = 1
    supports_capabilities: tuple[str, ...] = (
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
    device_name: str = "MacBook Pro"
    language: str = "en-US"
    retry_count: int = 0
    platform_name: str = "macOS"
    lookup_agent_prefix: str = "com.apple.madrid-lookup"
    apple_epoch_offset_seconds: float = 978_307_200.0
    apple_epoch_decimals: int = 6
    identity_version: int = 2
    ngm_version: int = 13
    key_transparency_version: int = 5
    nonce_prefix: bytes = b"\x01"
    nonce_random_bytes: int = 8
    signature_prefix: bytes = b"\x01\x01"
    nanoseconds_per_millisecond: int = 1_000_000
    milliseconds_per_second: int = 1000
    gzip_level: int = 6
    deflate_level: int = 6
    raw_deflate_window_bits: int = -15
    status_success: int = 0
    user_id_prefix: str = "D:"
    baa_version: str = "1"
    baa_supported: str = "1"
    baa_header_source: str = "0"
    baa_device_type: str = "1"
    absinthe_baa_value: str = "true"
    # What the new form signs: this text, once on its own and once behind the hash of the body.
    baa_time_text: str = "|x-apple-baa-time={time_ms}|x-apple-baa-version=1"
    lookup_timeout_seconds: float = 15.0

    class HeaderNames(BaseModel, frozen=True):
        """The headers an IDS request carries, in Apple's spelling. A registration numbers its accounts from 0."""

        push_token: str = "x-push-token"
        push_certificate: str = "x-push-cert"
        push_nonce: str = "x-push-nonce"
        push_signature: str = "x-push-sig"
        authentication_user_id: str = "x-auth-user-id-0"
        authentication_certificate: str = "x-auth-cert-0"
        authentication_nonce: str = "x-auth-nonce-0"
        authentication_signature: str = "x-auth-sig-0"
        baa_message: str = "baa-message"
        baa_signature: str = "baa-signature"
        baa_certificates: str = "baa-certs"
        absinthe_baa: str = "absinthe-baa"
        modern_version: str = "x-apple-baa-version"
        modern_time: str = "x-apple-baa-time"
        modern_certificate: str = "x-apple-baa-cert"
        modern_signature: str = "x-apple-baa-sig"
        modern_alternative_signature: str = "x-apple-baa-sig-alt"
        modern_supported: str = "x-apple-baa-supported"
        modern_header_source: str = "x-apple-baa-header-source"
        device_type: str = "x-apple-i-device-type"

    class Keys(BaseModel, frozen=True):
        """The keys of the IDS plists, in Apple's spelling."""

        authentication_data: str = "authentication-data"
        authentication_token: str = "auth-token"
        certificate_request: str = "csr"
        realm_user_id: str = "realm-user-id"
        status: str = "status"
        certificate: str = "cert"
        alert: str = "alert"
        body: str = "body"
        bag: str = "bag"
        signature: str = "signature"
        certificates: str = "certs"
        hardware_version: str = "hardware-version"
        language: str = "language"
        retry_count: str = "retry-count"
        os_version: str = "os-version"
        software_version: str = "software-version"
        device_name: str = "device-name"
        validation_data: str = "validation-data"
        private_device_data: str = "private-device-data"
        services: str = "services"
        service: str = "service"
        capabilities: str = "capabilities"
        sub_services: str = "sub-services"
        users: str = "users"
        user_id: str = "user-id"
        uris: str = "uris"
        uri: str = "uri"
        client_data: str = "client-data"
        kt_loggable_data: str = "kt-loggable-data"
        flags: str = "flags"
        name: str = "name"
        version: str = "version"
        public_message_identity_key: str = "public-message-identity-key"
        public_message_identity_version: str = "public-message-identity-version"
        public_message_identity_ngm_version: str = "public-message-identity-ngm-version"
        kt_version: str = "kt-version"
        ngm_prekey_data: str = "public-message-ngm-device-prekey-data-key"
        registered_public_data: str = "ngm-message-protection-public-data-registered"
        apple_epoch_seconds: str = "d"
        build: str = "pb"
        platform: str = "pn"
        platform_version: str = "pv"
        device_uuid: str = "u"
        # The control topic's messages name their command this way, where a Madrid envelope says `c`.
        command: str = "command"

    # `private-device-data`: the integers Apple's `identityservicesd` sends, in the order it sends them.
    private_device_integers: dict[str, int] = {
        "ap": 1,
        "dt": 1,
        "gt": 1,
        "h": 1,
        "ktf": 1,
        "ktv": 120,
        "m": 1,
        "p": 1,
        "s": 1,
        "t": 1,
        "v": 1,
    }
    header_names: HeaderNames = HeaderNames()
    keys: Keys = Keys()


SIGNER = SignerProtocol()
RSA_KEYS = RSAKeyProtocol()
IDS = IdentityServiceProtocol()
