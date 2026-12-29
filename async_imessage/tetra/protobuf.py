from enum import IntEnum
from itertools import takewhile
from typing import assert_never

from pydantic import BaseModel

from async_imessage.tetra.enums import ProtobufWireType


class ProtobufCodec:
    """Minimal protobuf wire encoder and decoder for Tetra messages and prekeys."""

    def encode_varint(self, value: int) -> bytes:
        output = bytearray()
        mask = 0x7F
        while value > mask:
            output.append((value & mask) | 0x80)
            value >>= 7
        output.append(value)
        return bytes(output)

    def read_varint(self, data: bytes, *, position: int, maximum_bytes: int = 10) -> tuple[int, int]:
        window = data[position : position + maximum_bytes]
        continued = bytes(takewhile(lambda byte: bool(byte & 0x80), window))
        if len(continued) >= len(window):
            raise ValueError("unterminated varint")
        chunk = window[: len(continued) + 1]
        value = sum((byte & 0x7F) << (7 * index) for index, byte in enumerate(chunk))
        return value, position + len(chunk)

    def encode_field(self, number: int, *, value: int | bytes) -> bytes:
        match value:
            case int():
                return self.encode_varint((number << 3) | ProtobufWireType.VARINT) + self.encode_varint(value)
            case bytes():
                key = self.encode_varint((number << 3) | ProtobufWireType.BYTES)
                return key + self.encode_varint(len(value)) + value
            case _:
                assert_never(value)

    def parse_fields(self, data: bytes) -> dict[int, int | bytes]:
        fields: dict[int, int | bytes] = {}
        position = 0
        while position < len(data):
            key, position = self.read_varint(data, position=position)
            match key & 0x07:
                case ProtobufWireType.VARINT:
                    value, position = self.read_varint(data, position=position)
                    fields[key >> 3] = value
                    continue
                case ProtobufWireType.BYTES:
                    length, position = self.read_varint(data, position=position)
                case ProtobufWireType.FIXED64:
                    length = 8
                case ProtobufWireType.FIXED32:
                    length = 4
                case wire_type:
                    raise ValueError(f"unsupported protobuf wire type {wire_type}")
            end = position + length
            fields[key >> 3] = data[position:end]
            position = end
        return fields

    def parse_message[Message: BaseModel](
        self, data: bytes, *, field_numbers: type[IntEnum], model_class: type[Message]
    ) -> Message:
        fields = self.parse_fields(data)
        return model_class.model_validate(
            {number.name.lower(): fields[number] for number in field_numbers if number in fields}
        )
