from enum import IntEnum, StrEnum

from pydantic import BaseModel


class SRPPasswordProtocol(StrEnum):
    """The two ways Apple prepares a password."""

    S2K = "s2k"
    S2K_FO = "s2k_fo"


class SRPProtocol(BaseModel, frozen=True):
    """The password proof Apple uses: SRP-6a with the 2048-bit group of RFC 5054."""

    group_prime: int = int(
        "ac6bdb41324a9a9bf166de5e1389582faf72b6651987ee07fc3192943db56050"
        "a37329cbb4a099ed8193e0757767a13dd52312ab4b03310dcd7f48a9da04fd50"
        "e8083969edb767b0cf6095179a163ab3661a05fbd5faaae82918a9962f0b93b8"
        "55f97993ec975eeaa80d740adbf4ff747359d041d5c33ea71d281e446b14773b"
        "ca97b43a23fb801676bd207a436c6481f1d2b9078717461a5b9d32e688f87748"
        "544523b524b0d57d5ea77a2775d2ecfa032cfbdbf52fb3786160279004e57ae6"
        "af874e7303ce53299ccc041c7bc308d82a5698f3a8d0c38271ae35f8e9dbfbb6"
        "94b5c803d89f7ae435de236d525f54759b65e372fcd68ef20fa7111f9e4aff73",
        16,
    )
    group_bytes: int = 256
    generator: int = 2
    hash_bytes: int = 32
    hash_algorithm: str = "sha256"
    minimum_iterations: int = 1
    maximum_iterations: int = 1_000_000
    scramble_separator: bytes = b":"


class GrandSlamErrorCode(IntEnum):
    """The error codes we can explain."""

    WRONG_PASSWORD = -20101
    ACCOUNT_LOCKED = -20209
    WRONG_TWO_FACTOR_CODE = -21669
    TEMPORARY_FAILURE = -22410
    STALE_ANISETTE = -22411
    STALE_ANISETTE_ALTERNATIVE = -29004
    THROTTLED = -22421


class TwoFactorAction(StrEnum):
    """What Apple says when it wants a two-factor code first."""

    TRUSTED_DEVICE = "trustedDeviceSecondaryAuth"
    SECONDARY = "secondaryAuth"


class GrandSlamProtocol(BaseModel, frozen=True):
    """GrandSlam, Apple's service for signing in to an Apple ID."""

    service_url: str = "https://gsa.apple.com/grandslam/GsService2"
    trusted_device_url: str = "https://gsa.apple.com/auth/verify/trusteddevice"
    validate_code_url: str = "https://gsa.apple.com/grandslam/GsService2/validate"
    status_success: int = 0
    trigger_usual_status: int = 401
    two_factor_code_digits: int = 6
    user_agent: str = "akd/1.0 CFNetwork/3860.600.21 Darwin/25.5.0"
    sign_in_accept_language: str = "en-US,en;q=0.9"
    two_factor_accept_language: str = "en-us"
    two_factor_accept: str = "text/x-xml-plist"
    plist_content_type: str = "text/x-xml-plist"
    context_type: str = "icloud"
    authentication_type: str = "0"
    client_app_name: str = "AuthKitLoginMac"
    client_bundle_identifier: str = "com.apple.iCloudHelper"

    class HeaderNames(BaseModel, frozen=True):
        """The headers of a sign-in request, in Apple's spelling."""

        context_type: str = "X-Apple-AK-Context-Type"
        authentication_type: str = "X-Apple-I-Auth-Type"
        client_app_name: str = "X-Apple-Client-App-Name"
        client_bundle_identifier: str = "X-Apple-I-Client-Bundle-Id"
        two_factor_client_info: str = "X-Mme-Client-Info"
        pet_header: str = "X-Apple-PE-Token"
        identity_header: str = "X-Apple-Identity-Token"
        security_code: str = "security-code"

    class Keys(BaseModel, frozen=True):
        """The keys of the request and answer dictionaries, in Apple's spelling."""

        header: str = "Header"
        request: str = "Request"
        response: str = "Response"
        header_version: str = "Version"
        header_version_value: str = "1.0.1"
        operation: str = "o"
        username: str = "u"
        protocols: str = "ps"
        client_public_key: str = "A2k"
        client_proof: str = "M1"
        server_proof: str = "M2"
        cookie: str = "c"
        client_provided_data: str = "cpd"
        operation_init: str = "init"
        operation_complete: str = "complete"
        protocol: str = "sp"
        salt: str = "s"
        iterations: str = "i"
        server_public_key: str = "B"
        encrypted_session: str = "spd"
        status: str = "Status"
        authentication_action: str = "au"
        error_code: str = "ec"
        error_message: str = "em"
        tokens: str = "t"
        credential: str = "token"
        dsid: str = "DsPrsId"
        adsid: str = "adsid"
        idms_identity: str = "GsIdmsToken"
        pet_service: str = "com.apple.gs.idms.pet"
        icloud_authentication_service: str = "com.apple.gs.icloud.auth"
        identity_separator: str = ":"

    class ClientProvidedData(BaseModel, frozen=True):
        """What Apple's own client says about itself inside each request."""

        bootstrap: str = "bootstrap"
        icscrec: str = "icscrec"
        pbe: str = "pbe"
        prkgen: str = "prkgen"
        svct: str = "svct"
        service: str = "iCloud"
        locale: str = "loc"

    class Encryption(BaseModel, frozen=True):
        """How the session is encrypted."""

        key_label: bytes = b"extra data key:"
        iv_label: bytes = b"extra data iv:"
        hmac_algorithm: str = "sha256"
        iv_bytes: int = 16

    two_factor_actions: tuple[TwoFactorAction, ...] = (TwoFactorAction.TRUSTED_DEVICE, TwoFactorAction.SECONDARY)
    status_hints: dict[int, str] = {
        GrandSlamErrorCode.WRONG_PASSWORD: "incorrect Apple ID password",
        GrandSlamErrorCode.ACCOUNT_LOCKED: "Apple ID account locked (unlock at appleid.apple.com)",
        GrandSlamErrorCode.WRONG_TWO_FACTOR_CODE: "invalid or expired two-factor security code",
        GrandSlamErrorCode.TEMPORARY_FAILURE: "temporary GrandSlam failure or rate limit",
        GrandSlamErrorCode.STALE_ANISETTE: "invalid or stale Anisette data (resync clock or reprovision)",
        GrandSlamErrorCode.STALE_ANISETTE_ALTERNATIVE: "invalid or stale Anisette data (resync clock or reprovision)",
        GrandSlamErrorCode.THROTTLED: "account or IP throttled by GrandSlam",
    }
    header_names: HeaderNames = HeaderNames()
    keys: Keys = Keys()
    client_provided_data: ClientProvidedData = ClientProvidedData()
    encryption: Encryption = Encryption()


class MobileMeProtocol(BaseModel, frozen=True):
    """The delegate login, where a sign-in is traded for the token each Apple service wants."""

    login_delegates_url: str = "https://setup.icloud.com/setup/iosbuddy/loginDelegates"
    user_agent: str = "com.apple.iCloudHelper/282 CFNetwork/1408.0.4 Darwin/22.5.0"
    plist_content_type: str = "application/x-plist"
    ids_protocol_version: str = "4"
    status_success: int = 0

    class HeaderNames(BaseModel, frozen=True):
        client_info: str = "X-Mme-Client-Info"
        adsid: str = "X-Apple-ADSID"

    class Keys(BaseModel, frozen=True):
        apple_id: str = "apple-id"
        client_id: str = "client-id"
        credential: str = "password"
        delegates: str = "delegates"
        mobileme: str = "com.apple.mobileme"
        private_ids: str = "com.apple.private.ids"
        protocol_version: str = "protocol-version"
        message: str = "message"
        title: str = "title"
        status: str = "status"
        status_message: str = "status-message"
        service_data: str = "service-data"
        ids_authentication: str = "auth-token"
        ids_profile_id: str = "profile-id"
        ids_realm_user_id: str = "realm-user-id"

    header_names: HeaderNames = HeaderNames()
    keys: Keys = Keys()


SRP = SRPProtocol()
GRAND_SLAM = GrandSlamProtocol()
MOBILE_ME = MobileMeProtocol()
