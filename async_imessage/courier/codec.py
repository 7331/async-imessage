import asyncio
from collections import deque
from collections.abc import Sequence

from async_imessage.courier.enums import CourierCommand
from async_imessage.courier.models import PackedPacket
from async_imessage.tetra.protobuf import ProtobufCodec


class PackedCodec:
    """Encoder and decoder for Apple's `apns-pack-v1` push wire format."""

    def __init__(self, cache_limit: int = 256) -> None:
        self.keys: deque[bytes] = deque(maxlen=cache_limit)
        self.values: deque[object] = deque(maxlen=cache_limit)
        self.protobuf = ProtobufCodec()

    def encode_packet(self, command: CourierCommand, *, attributes: Sequence[tuple[int, int | bytes]]) -> bytes:
        body = b"".join(self.encode_attribute(key, value=value) for key, value in attributes)
        extended = 0xFF
        length = (
            bytes([len(body)])
            if len(body) < extended
            else bytes([extended]) + self.protobuf.encode_varint(len(body) - extended)
        )
        return bytes([command]) + length + body

    def encode_attribute(self, key: int, *, value: int | bytes) -> bytes:
        inline_limit = 0x0F
        encoded_key = (
            bytes([key]) if key <= inline_limit else self.encode_tagged(bits=4, prefix=0x10, value=0) + bytes([key])
        )
        small_max = 31
        match value:
            case bytes():
                encoded_value = self.encode_tagged(bits=6, prefix=0x00, value=len(value)) + value
            case int() if 0 <= value <= small_max:
                encoded_value = bytes([0x80 | value])
            case int():
                significant = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
                encoded_value = bytes([0xA0 | (len(significant) - 1)]) + significant
        return encoded_key + encoded_value

    def encode_tagged(self, *, bits: int, prefix: int, value: int) -> bytes:
        mask = (1 << bits) - 1
        if value < mask:
            return bytes([prefix | value])
        return bytes([prefix | mask]) + self.protobuf.encode_varint(value - mask)

    async def read_packet(self, reader: asyncio.StreamReader) -> PackedPacket:
        command, body_length = await reader.readexactly(2)
        extended = 0xFF
        if body_length == extended:
            varint = await reader.readexactly(1)
            while varint[-1] & 0x80:
                varint += await reader.readexactly(1)
            rest, _ = self.protobuf.read_varint(varint, position=0)
            body_length += rest
        body = await reader.readexactly(body_length)
        return PackedPacket(command=command, attributes=self.decode_attributes(body))

    def decode_attributes(self, body: bytes) -> tuple[tuple[int | bytes, object], ...]:
        position = 0
        attributes: list[tuple[int | bytes, object]] = []
        while position < len(body):
            attribute, position = self.read_attribute(body, position=position)
            attributes.append(attribute)
        return tuple(attributes)

    def read_attribute(self, data: bytes, *, position: int) -> tuple[tuple[int | bytes, object], int]:
        tag = data[position]
        position += 1
        if tag & 0x20:
            index, position = self.read_tagged(data, position=position, bits=5, first_byte=tag)
            key: int | bytes = self.keys[len(self.keys) - 1 - index]
        elif tag & 0x10:
            length, position = self.read_tagged(data, position=position, bits=4, first_byte=tag)
            key = data[position : position + length + 1]
            position += length + 1
            self.keys.append(key)
        else:
            key = tag & 0x0F

        if tag & 0x80:
            first = data[position]
            index, position = self.read_tagged(data, position=position + 1, bits=8, first_byte=first)
            value = self.values[len(self.values) - 1 - index]
        else:
            value, position = self.read_value(data, position=position)
            if tag & 0x40:
                self.values.append(value)
        return (key, value), position

    def read_value(self, data: bytes, *, position: int) -> tuple[object, int]:
        tag = data[position]
        position += 1
        match tag & 0xC0:
            case 0x00:
                length, position = self.read_tagged(data, position=position, bits=6, first_byte=tag)
                return data[position : position + length], position + length
            case 0x40:
                length, position = self.read_tagged(data, position=position, bits=5, first_byte=tag)
                return data[position : position + length].decode(), position + length
            case 0x80:
                if not tag & 0x20:
                    return tag & 0x1F, position
                size = (tag & 0x07) + 1
                magnitude = int.from_bytes(data[position : position + size], "big")
                return (-magnitude if tag & 0x08 else magnitude), position + size
            case _:
                return self.read_container(data, position=position, tag=tag)

    def read_container(self, data: bytes, *, position: int, tag: int) -> tuple[object, int]:
        match tag & 0xF0:
            case 0xC0:
                count, position = self.read_tagged(data, position=position, bits=4, first_byte=tag)
                entries: list[tuple[int | bytes, object]] = []
                for _ in range(count):
                    entry, position = self.read_attribute(data, position=position)
                    entries.append(entry)
                return tuple(entries), position
            case 0xD0:
                count, position = self.read_tagged(data, position=position, bits=4, first_byte=tag)
                items: list[object] = []
                for _ in range(count):
                    item, position = self.read_value(data, position=position)
                    items.append(item)
                return tuple(items), position
        match tag:
            case 0xE0:
                return False, position
            case 0xE1:
                return True, position
            case _:
                raise ValueError(f"unknown packed value tag 0x{tag:02x}")

    def read_tagged(self, data: bytes, *, position: int, bits: int, first_byte: int) -> tuple[int, int]:
        mask = (1 << bits) - 1
        if (low := first_byte & mask) < mask:
            return low, position
        rest, next_position = self.protobuf.read_varint(data, position=position)
        return mask + rest, next_position
