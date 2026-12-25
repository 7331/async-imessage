from pydantic import BaseModel

from async_imessage.courier.enums import MadridCommand
from async_imessage.enums import ReceiptKind


class PackedGrammar(BaseModel, frozen=True):
    """Attribute tag bits and value tags of `apns-pack-v1`."""

    value_from_cache: int = 0x80
    insert_value_into_cache: int = 0x40
    key_from_cache: int = 0x20
    literal_key: int = 0x10
    inline_field_mask: int = 0x0F
    # The top two bits of a value tag say the kind; the top four, the family within it (a wide integer, a
    # dictionary or an array).
    tag_kind_mask: int = 0xC0
    tag_family_mask: int = 0xF0
    bytes_tag: int = 0x00
    string_tag: int = 0x40
    integer_tag: int = 0x80
    small_int: int = 0x80
    multi_byte_int: int = 0xA0
    nested_dict: int = 0xC0
    nested_array: int = 0xD0
    false_value: int = 0xE0
    true_value: int = 0xE1
    small_int_mask: int = 0x1F
    reserved_string_bit: int = 0x20
    # A number may also come as a big-endian integer of this many bytes.
    byte_number_widths: tuple[int, ...] = (1, 2, 4)
    multi_byte_length_mask: int = 0x07
    multi_byte_sign: int = 0x08
    int64_bits: int = 64
    extended_length: int = 0xFF
    key_index_bits: int = 5
    key_length_bits: int = 4
    bytes_length_bits: int = 6
    string_length_bits: int = 5
    value_index_bits: int = 8
    small_int_max: int = 31


class CourierProtocol(BaseModel, frozen=True):
    """Apple's push courier: where it is and how we talk to it."""

    hostname: str = "courier.push.apple.com"
    host_count: int = 50
    first_host_number: int = 1
    port: int = 5223
    # Through a proxy we use this one, because many proxies admit only 80 and 443.
    proxy_port: int = 443
    # The protocol names we offer, in this order, and how many keys and values each makes us remember.
    cache_limits: dict[str, int] = {
        "apns-pack-v1": 256,
        "apns-pack-v1:4096:4096": 4096,
        "apns-pack-v1:256:256": 256,
        "apns-pack-v1:1024:1024": 1024,
        "apns-pack-v1:512:512": 512,
    }
    maximum_packet_body_bytes: int = 4 * 1024 * 1024
    maximum_nesting_depth: int = 32
    maximum_container_entries: int = 1024
    connect_flags: int = 65
    connect_protocol_version: int = 9
    active_state: int = 1
    state_maximum: int = 0x7FFFFFFF
    # apsd starts its message ids at a random point under this many bits, and never sends 0.
    message_id_bits: int = 31
    minimum_message_id: int = 1
    message_id_wrap: int = 0x1_0000_0000
    # An ack echoes the low bytes of the notification's id, which is a UInt32.
    ack_message_id_bytes: int = 4
    keepalive_interval_seconds: float = 60.0
    handshake_timeout_seconds: float = 30.0
    reconnect_delays_seconds: tuple[float, ...] = (1.0, 2.0, 4.0, 8.0, 16.0, 30.0)
    # The push certificate's key is too small for OpenSSL's usual security level.
    cipher_list: str = "DEFAULT:@SECLEVEL=1"
    ack_status_ok: int = 0
    # Apple writes the status as a number or as bytes, and leaves it out when all is well.
    accepted_ack_statuses: tuple[int | bytes | None, ...] = (None, 0, b"\x00")
    topic_madrid: str = "com.apple.madrid"
    topic_private_ids: str = "com.apple.private.ids"
    topic_alloy_sms: str = "com.apple.private.alloy.sms"
    subscribed_topics: tuple[str, ...] = (topic_alloy_sms, topic_madrid, topic_private_ids)


class IDQueryProtocol(BaseModel, frozen=True):
    """The `c = 96` lookup that turns a handle into devices and keys."""

    protocol_version: str = "1640"
    content_type: str = "application/x-apple-plist"
    bag_key: str = "id-query"
    response_timeout_seconds: float = 15.0
    gzip_level: int = 9
    envelope_version: int = 2
    success_status: int = 0
    # Both flags a lookup sets for Apple, in Apple's spelling.
    flag_set: str = "true"

    class HeaderNames(BaseModel, frozen=True):
        """The headers a lookup carries besides the content ones, in Apple's spelling."""

        signature: str = "x-id-sig"
        nonce: str = "x-id-nonce"
        certificate: str = "x-id-cert"
        self_handle: str = "x-id-self-uri"
        protocol_version: str = "x-protocol-version"
        user_agent: str = "user-agent"
        required_for_message: str = "x-required-for-message"
        result_expected: str = "x-result-expected"

    class Keys(BaseModel, frozen=True):
        """The field names of a device and of a handle's entry in the lookup's reply, in Apple's spelling."""

        status: str = "status"
        push_token: str = "push-token"
        session_token: str = "session-token"
        results: str = "results"
        identities: str = "identities"

    header_names: HeaderNames = HeaderNames()
    keys: Keys = Keys()


class MadridProtocol(BaseModel, frozen=True):
    """The envelope around every iMessage command."""

    protocol_version: int = 8
    batch_count: int = 1
    message_version: str = "1"
    group_version: str = "8"
    stale_key_status: int = 5032
    confirmation_timeout_seconds: float = 5.0
    # How many texts we can still send again when a device refuses one late.
    remembered_texts: int = 100
    tetra_failure_status: int = 200
    # Apple reports a Tetra failure by this status, or by naming Tetra in the message.
    tetra_failure_name: str = "Tetra"
    # What a message is signed with beside its text. Some devices sign the topic, others nothing.
    accepted_authenticated_data: tuple[bytes, ...] = (b"com.apple.madrid", b"")
    refresh_commands: tuple[int, ...] = (32, 34, 66)
    # Played and saved count as read: the message does not need looking at again.
    receipt_kinds: dict[int, ReceiptKind] = {
        MadridCommand.DELIVERED: ReceiptKind.DELIVERED,
        MadridCommand.READ: ReceiptKind.READ,
        MadridCommand.PLAYED: ReceiptKind.READ,
        MadridCommand.SAVED: ReceiptKind.READ,
    }
    gzip_level: int = 9
    email_scheme: str = "mailto:"
    phone_scheme: str = "tel:"
    phone_prefix: str = "+"
    phone_separators: str = "- ()."
    email_sign: str = "@"

    class Keys(BaseModel, frozen=True):
        """The field names of a Madrid envelope and of a text message's own plist, in Apple's spelling."""

        command: str = "c"
        message_guid: str = "U"
        sender: str = "sP"
        timestamp: str = "e"
        devices: str = "dtl"
        encryption: str = "E"
        receipt_requested: str = "D"
        payload: str = "P"
        handle: str = "tP"
        batch_count: str = "fcn"
        message_id: str = "i"
        user_agent: str = "ua"
        version: str = "v"
        body: str = "b"
        headers: str = "h"
        url: str = "u"
        content_type: str = "cT"
        status: str = "s"
        failed_message_guid: str = "fU"
        failure_status: str = "fR"
        failure_message: str = "fRM"
        sender_token: str = "t"
        session_token: str = "sT"
        text: str = "t"
        handles: str = "p"
        text_message_guid: str = "r"
        group_id: str = "gid"
        group_name: str = "n"
        subject: str = "s"
        group_version: str = "gv"
        participants_version: str = "pv"
        typing: str = "typing"
        reaction: str = "amt"
        balloon: str = "bid"

    keys: Keys = Keys()

    @property
    def unsupported_inner_keys(self) -> tuple[str, ...]:
        """What a `c = 100` envelope carries when it is not a text message."""
        return (self.keys.typing, self.keys.reaction, self.keys.balloon)


PACKED_GRAMMAR = PackedGrammar()
COURIER = CourierProtocol()
ID_QUERY = IDQueryProtocol()
MADRID = MadridProtocol()
