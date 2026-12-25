import hashlib
from collections import deque

from async_imessage.configuration import BITS_PER_BYTE
from async_imessage.courier.constants import COURIER, PACKED_GRAMMAR
from async_imessage.courier.enums import ConnectField, CourierCommand, NotificationField
from async_imessage.errors import ProtocolError
from async_imessage.models import IMessageModel
from async_imessage.varint import encode_varint, read_varint


class PackedDict(IMessageModel):
    """A nested dictionary, as a list of pairs because Apple's keys can repeat."""

    entries: tuple[tuple[PackedKey, PackedValue], ...] = ()


class PackedArray(IMessageModel):
    items: tuple[PackedValue, ...] = ()


# A number, inline when it fits the tag's low four bits and one literal byte when it does not, or a literal name.
type PackedKey = int | bytes
type PackedValue = bytes | str | int | bool | PackedDict | PackedArray
type PackedAttribute = tuple[PackedKey, PackedValue]


class PackedPacket(IMessageModel):
    """One packet from Apple. Reading a field as another kind than it has is an error."""

    command: int
    attributes: tuple[PackedAttribute, ...]

    def find_field(self, field_id: int) -> PackedValue | None:
        for key, value in self.attributes:
            if key in (field_id, bytes([field_id])):
                return value
        return None

    def get_field_bytes(self, field_id: int) -> bytes:
        if (value := self.find_field_bytes(field_id)) is None:
            raise ProtocolError(f"packet 0x{self.command:02x} has no field {field_id}")
        return value

    def find_field_bytes(self, field_id: int) -> bytes | None:
        match self.find_field(field_id):
            case bytes() as value:
                return value
            case None:
                return None
            case _:
                raise ProtocolError(f"packet 0x{self.command:02x} field {field_id} is not bytes")

    def find_field_int(self, field_id: int) -> int | None:
        """A number, which Apple also writes as a few big-endian bytes."""
        match self.find_field(field_id):
            case int() as value:
                return value
            case bytes() as value if len(value) in PACKED_GRAMMAR.byte_number_widths:
                return int.from_bytes(value, "big")
            case None:
                return None
            case _:
                raise ProtocolError(f"packet 0x{self.command:02x} field {field_id} is not a number")


def encode_tagged(*, bits: int, prefix: int, value: int) -> bytes:
    """`value` in the low `bits` of `prefix`, or all ones plus a varint of the rest."""
    mask = (1 << bits) - 1
    if value < mask:
        return bytes([prefix | value])
    return bytes([prefix | mask]) + encode_varint(value - mask)


def encode_body_length(length: int) -> bytes:
    """Under 255 in one byte; otherwise `0xFF` and a varint of `length - 255`."""
    if length < PACKED_GRAMMAR.extended_length:
        return bytes([length])
    return bytes([PACKED_GRAMMAR.extended_length]) + encode_varint(length - PACKED_GRAMMAR.extended_length)


class EntryCache[T]:
    """The last keys or values Apple sent, which a later packet may name by position."""

    def __init__(self, limit: int) -> None:
        self.entries: deque[T] = deque(maxlen=limit)

    def get(self, index_from_recent: int) -> T:
        if index_from_recent >= len(self.entries):
            raise ProtocolError(f"packed cache index {index_from_recent} is out of range ({len(self.entries)} entries)")
        return self.entries[len(self.entries) - 1 - index_from_recent]

    def add(self, item: T) -> None:
        self.entries.append(item)


class DecodingCache:
    """The keys and values Apple may name again later on the same connection."""

    def __init__(self, limit: int) -> None:
        self.keys: EntryCache[bytes] = EntryCache(limit)
        self.values: EntryCache[PackedValue] = EntryCache(limit)


def encode_int(value: int) -> bytes:
    if 0 <= value <= PACKED_GRAMMAR.small_int_max:
        return bytes([PACKED_GRAMMAR.small_int | value])
    magnitude = abs(value)
    significant = magnitude.to_bytes(max(1, (magnitude.bit_length() + BITS_PER_BYTE - 1) // BITS_PER_BYTE), "big")
    sign = PACKED_GRAMMAR.multi_byte_sign if value < 0 else 0
    return bytes([PACKED_GRAMMAR.multi_byte_int | sign | (len(significant) - 1)]) + significant


def encode_value(value: PackedValue) -> bytes:
    match value:
        case True | False:
            return bytes([PACKED_GRAMMAR.true_value if value else PACKED_GRAMMAR.false_value])
        case int():
            return encode_int(value)
        case bytes():
            return (
                encode_tagged(bits=PACKED_GRAMMAR.bytes_length_bits, prefix=PACKED_GRAMMAR.bytes_tag, value=len(value))
                + value
            )
        case str():
            encoded = value.encode()
            return (
                encode_tagged(
                    bits=PACKED_GRAMMAR.string_length_bits, prefix=PACKED_GRAMMAR.string_tag, value=len(encoded)
                )
                + encoded
            )
        case PackedDict(entries=entries):
            head = encode_tagged(
                bits=PACKED_GRAMMAR.key_length_bits, prefix=PACKED_GRAMMAR.nested_dict, value=len(entries)
            )
            return head + b"".join(encode_attribute(key, value=item) for key, item in entries)
        case PackedArray(items=items):
            head = encode_tagged(
                bits=PACKED_GRAMMAR.key_length_bits, prefix=PACKED_GRAMMAR.nested_array, value=len(items)
            )
            return head + b"".join(encode_value(item) for item in items)


def encode_attribute(key: PackedKey, *, value: PackedValue) -> bytes:
    match key:
        case int() if key <= PACKED_GRAMMAR.inline_field_mask:
            encoded_key = bytes([key])
        case int():
            encoded_key = encode_key(bytes([key]))
        case bytes():
            encoded_key = encode_key(key)
    return encoded_key + encode_value(value)


def encode_key(key_bytes: bytes) -> bytes:
    return (
        encode_tagged(bits=PACKED_GRAMMAR.key_length_bits, prefix=PACKED_GRAMMAR.literal_key, value=len(key_bytes) - 1)
        + key_bytes
    )


def encode_packet(command: CourierCommand, *, attributes: tuple[PackedAttribute, ...]) -> bytes:
    body = b"".join(encode_attribute(key, value=value) for key, value in attributes)
    return bytes([command]) + encode_body_length(len(body)) + body


class Cursor:
    """Reads a packet body from start to end."""

    def __init__(self, data: bytes, *, cache: DecodingCache) -> None:
        self.data = data
        self.position = 0
        self.cache = cache

    def take(self, count: int) -> bytes:
        end = self.position + count
        if end > len(self.data):
            raise ProtocolError(f"packed value of {count} bytes exceeds the remaining {len(self.data) - self.position}")
        chunk = self.data[self.position : end]
        self.position = end
        return chunk

    def read_tagged(self, *, bits: int, first_byte: int) -> int:
        mask = (1 << bits) - 1
        low = first_byte & mask
        if low < mask:
            return low
        rest, self.position = read_varint(self.data, position=self.position)
        return mask + rest


def decode_value(cursor: Cursor, *, depth: int) -> PackedValue:
    if depth > COURIER.maximum_nesting_depth:
        raise ProtocolError("packed value nesting exceeds maximum depth")
    tag = cursor.take(1)[0]
    kind = tag & PACKED_GRAMMAR.tag_kind_mask
    if kind == PACKED_GRAMMAR.bytes_tag:
        return cursor.take(cursor.read_tagged(bits=PACKED_GRAMMAR.bytes_length_bits, first_byte=tag))
    if kind == PACKED_GRAMMAR.string_tag:
        return decode_string(cursor, tag=tag)
    if kind == PACKED_GRAMMAR.integer_tag:
        return decode_int(cursor, tag=tag)
    return decode_container(cursor, tag=tag, depth=depth)


def decode_string(cursor: Cursor, *, tag: int) -> str:
    if tag & PACKED_GRAMMAR.reserved_string_bit:
        raise ProtocolError(f"reserved packed string tag 0x{tag:02x}")
    try:
        return cursor.take(cursor.read_tagged(bits=PACKED_GRAMMAR.string_length_bits, first_byte=tag)).decode()
    except UnicodeDecodeError as error:
        raise ProtocolError(f"packed string is not UTF-8: {error}") from error


def decode_int(cursor: Cursor, *, tag: int) -> int:
    if not tag & PACKED_GRAMMAR.reserved_string_bit:
        return tag & PACKED_GRAMMAR.small_int_mask
    if tag & PACKED_GRAMMAR.tag_family_mask != PACKED_GRAMMAR.multi_byte_int:
        raise ProtocolError(f"unknown packed integer tag 0x{tag:02x}")
    magnitude = int.from_bytes(cursor.take((tag & PACKED_GRAMMAR.multi_byte_length_mask) + 1), "big")
    if not tag & PACKED_GRAMMAR.multi_byte_sign:
        if magnitude >= 1 << PACKED_GRAMMAR.int64_bits:
            raise ProtocolError("packed positive integer overflows")
        return magnitude
    if magnitude > 1 << (PACKED_GRAMMAR.int64_bits - 1):
        raise ProtocolError("packed negative integer overflows")
    return -magnitude


def decode_container(cursor: Cursor, *, tag: int, depth: int) -> PackedValue:
    if tag & PACKED_GRAMMAR.tag_family_mask == PACKED_GRAMMAR.nested_dict:
        count = read_container_count(cursor, tag=tag)
        return PackedDict(entries=tuple(decode_attribute(cursor, depth=depth + 1) for _ in range(count)))
    if tag & PACKED_GRAMMAR.tag_family_mask == PACKED_GRAMMAR.nested_array:
        count = read_container_count(cursor, tag=tag)
        return PackedArray(items=tuple(decode_value(cursor, depth=depth + 1) for _ in range(count)))
    if tag == PACKED_GRAMMAR.false_value:
        return False
    if tag == PACKED_GRAMMAR.true_value:
        return True
    raise ProtocolError(f"unknown packed value tag 0x{tag:02x}")


def read_container_count(cursor: Cursor, *, tag: int) -> int:
    count = cursor.read_tagged(bits=PACKED_GRAMMAR.key_length_bits, first_byte=tag)
    if count > COURIER.maximum_container_entries:
        raise ProtocolError(
            f"packed container has {count} entries, over the limit of {COURIER.maximum_container_entries}"
        )
    return count


def decode_attribute(cursor: Cursor, *, depth: int) -> PackedAttribute:
    tag = cursor.take(1)[0]
    return decode_key(cursor, tag=tag), decode_attribute_value(cursor, tag=tag, depth=depth)


def decode_key(cursor: Cursor, *, tag: int) -> PackedKey:
    if tag & PACKED_GRAMMAR.key_from_cache:
        return cursor.cache.keys.get(cursor.read_tagged(bits=PACKED_GRAMMAR.key_index_bits, first_byte=tag))
    if tag & PACKED_GRAMMAR.literal_key:
        key = cursor.take(cursor.read_tagged(bits=PACKED_GRAMMAR.key_length_bits, first_byte=tag) + 1)
        cursor.cache.keys.add(key)
        return key
    return tag & PACKED_GRAMMAR.inline_field_mask


def decode_attribute_value(cursor: Cursor, *, tag: int, depth: int) -> PackedValue:
    if tag & PACKED_GRAMMAR.value_from_cache:
        first = cursor.take(1)[0]
        return cursor.cache.values.get(cursor.read_tagged(bits=PACKED_GRAMMAR.value_index_bits, first_byte=first))
    value = decode_value(cursor, depth=depth)
    if tag & PACKED_GRAMMAR.insert_value_into_cache:
        cursor.cache.values.add(value)
    return value


def decode_attributes(body: bytes, *, cache: DecodingCache) -> tuple[PackedAttribute, ...]:
    cursor = Cursor(body, cache=cache)
    attributes: list[PackedAttribute] = []
    while cursor.position < len(body):
        if len(attributes) >= COURIER.maximum_container_entries:
            raise ProtocolError("packet attribute count exceeds limit")
        attributes.append(decode_attribute(cursor, depth=0))
    return tuple(attributes)


def hash_topic(topic: str) -> bytes:
    return hashlib.sha1(topic.encode(), usedforsecurity=False).digest()


def read_ack_message_id(packet: PackedPacket) -> int:
    """The id to confirm a notification with: the low four bytes of its own. Without one we send 0, because Apple drops
    a connection that never confirms."""
    match packet.find_field(NotificationField.MESSAGE_ID):
        case bytes() as value:
            return int.from_bytes(value[-COURIER.ack_message_id_bytes :], "big")
        case int() as value:
            return value % COURIER.message_id_wrap
        case _:
            return 0


def build_notification_attributes(
    *, topic: str, destination_token: bytes, payload: bytes, message_id: int
) -> tuple[PackedAttribute, ...]:
    return (
        (NotificationField.TOPIC_HASH, hash_topic(topic)),
        (NotificationField.DESTINATION_TOKEN, destination_token),
        (NotificationField.PAYLOAD, payload),
        (NotificationField.MESSAGE_ID, message_id),
    )


def build_connect_attributes(token: bytes) -> tuple[PackedAttribute, ...]:
    """The fields of a Connect packet. The first connection has no token to name yet."""
    known_token: tuple[PackedAttribute, ...] = ((ConnectField.TOKEN, token),) if token else ()
    return (
        *known_token,
        (ConnectField.STATE, COURIER.active_state),
        (ConnectField.FLAGS, COURIER.connect_flags),
        (ConnectField.PROTOCOL_VERSION, COURIER.connect_protocol_version),
    )
