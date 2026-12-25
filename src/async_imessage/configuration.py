from pathlib import Path

from pydantic import BaseModel, HttpUrl, Secret, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """What you can change without touching the code."""

    model_config = SettingsConfigDict(env_prefix="ASYNC_IMESSAGE_", frozen=True, hide_input_in_errors=True)

    state_directory: Path = Path.home() / ".local" / "share" / "async-imessage"
    hardware_model: str = "MacBookPro18,3"
    os_version: str = "13.4.1"
    os_build: str = "22F82"
    id_query_url: str = "https://query.ess.apple.com/WebObjects/QueryService.woa/wa/query"
    # An HTTP or HTTPS proxy, with its user and password in the address when it wants them.
    proxy: Secret[HttpUrl] | None = None
    signer_command: str | None = None
    signer_url: str | None = None
    signer_token: SecretStr | None = None

    @property
    def device_user_agent(self) -> str:
        """How Apple's messaging programs describe the device they run on."""
        return f"[{CLIENT_INFO.operating_system},{self.os_version},{self.os_build},{self.hardware_model}]"

    @property
    def auth_kit_client_info(self) -> str:
        """How Apple's sign-in program describes the device it runs on."""
        system = f"{CLIENT_INFO.operating_system};{self.os_version};{self.os_build}"
        return f"<{self.hardware_model}> <{system}> <{CLIENT_INFO.auth_kit}>"


class ClientInfo(BaseModel, frozen=True):
    """The system and framework names Apple's programs introduce themselves with."""

    operating_system: str = "macOS"
    auth_kit: str = "com.apple.AuthKit/1 (com.apple.akd/1.0)"


class HTTPHeaderNames(BaseModel, frozen=True):
    """The header names every Apple service reads the same way, and the values we always send under two of them."""

    accept: str = "Accept"
    accept_everything: str = "*/*"
    gzip_encoding: str = "gzip"
    accept_language: str = "Accept-Language"
    accept_encoding: str = "Accept-Encoding"
    user_agent: str = "User-Agent"
    content_type: str = "Content-Type"
    content_encoding: str = "Content-Encoding"
    host: str = "Host"
    connection: str = "Connection"
    authorization: str = "Authorization"
    proxy_authorization: str = "Proxy-Authorization"
    basic_scheme: str = "Basic "
    client_info: str = "X-MMe-Client-Info"


class AppleHTTPSProtocol(BaseModel, frozen=True):
    """How we talk to Apple's web services."""

    # Apple signs in people on this host under a certificate of its own.
    sign_in_host: str = "https://gsa.apple.com"
    request_timeout_seconds: float = 30.0
    maximum_body_bytes: int = 4 * 1024 * 1024
    # The window bits zlib wants for a gzip member: 16 for the gzip wrapper round deflate's 15.
    gzip_window_bits: int = 16 + 15


class PlistFormat(BaseModel, frozen=True):
    """How to tell the three shapes Apple's plists arrive in: a binary plist, a whole XML one, or a bare `<dict>` with
    nothing around it."""

    binary_start: bytes = b"bplist"
    document_start: bytes = b"<?xml"
    plist_start: bytes = b"<plist"
    fragment_prologue: bytes = b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0">'
    fragment_epilogue: bytes = b"</plist>"
    leading_whitespace: bytes = b" \t\n\x0c\r"
    trailing_ignored: bytes = b" \t\n\x0c\r\x00"


class StateFile(BaseModel, frozen=True):
    """Where the client saves its devices and sessions, and the lock it holds while it runs."""

    name: str = "client.json"
    lock_name: str = "client.lock"
    # How many delivered messages we remember, to recognise one Apple delivers again.
    maximum_delivered_guids: int = 1000


class StateFilePermissions(BaseModel, frozen=True):
    """Who may read the state folder and the files in it: their owner only, because they hold keys and tokens."""

    directory_mode: int = 0o700
    file_mode: int = 0o600
    temporary_suffix_bytes: int = 8


class SetupFiles(BaseModel, frozen=True):
    """The files a sign-up leaves in the state folder."""

    device_identity: str = "device.json"
    push_identity: str = "push_identity.json"
    ngm_identity: str = "ngm_identity.json"
    message_identity: str = "message_identity.json"
    registration: str = "registration.json"


class PEMFormat(BaseModel, frozen=True):
    """How to tell a PEM file from a DER one."""

    start: bytes = b"-----BEGIN"
    certificate_start: bytes = b"-----BEGIN CERTIFICATE-----"


class WordFormat(BaseModel, frozen=True):
    """The 32-bit word every one of Apple's obfuscated ciphers works on, and the byte and the sixteen-bit lane inside
    it."""

    word_bytes: int = 4
    word_bits: int = 32
    word_mask: int = 0xFFFF_FFFF
    short_mask: int = 0xFFFF
    byte_mask: int = 0xFF


BITS_PER_BYTE = 8
# Apple's root certificates travel with the package, as PEM.
APPLE_ROOT_CERTIFICATES = "apple_root_ca.pem"
# Every gzipped body starts with these two bytes, compressed or not.
GZIP_MAGIC = b"\x1f\x8b"
CLIENT_INFO = ClientInfo()
HTTP_HEADERS = HTTPHeaderNames()
APPLE_HTTPS = AppleHTTPSProtocol()
PLIST = PlistFormat()
STATE_FILE = StateFile()
STATE_FILE_PERMISSIONS = StateFilePermissions()
SETUP_FILES = SetupFiles()
PEM = PEMFormat()
WORDS = WordFormat()
