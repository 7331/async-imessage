from enum import IntEnum
from typing import assert_never

from pydantic import BaseModel

from async_imessage.errors import ProtocolError
from async_imessage.tetra.constants import PROTOBUF, ProtobufWireType
from async_imessage.varint import encode_varint, read_varint

type FieldValue = int | bytes


def encode_field(number: int, *, value: FieldValue) -> bytes:
    match value:
        case int():
            return encode_key(number, wire_type=ProtobufWireType.VARINT) + encode_varint(value)
        case bytes():
            return encode_key(number, wire_type=ProtobufWireType.BYTES) + encode_varint(len(value)) + value
        case _:
            assert_never(value)


def encode_fixed64_field(number: int, *, value: bytes) -> bytes:
    return encode_key(number, wire_type=ProtobufWireType.FIXED64) + value


def encode_key(number: int, *, wire_type: ProtobufWireType) -> bytes:
    return encode_varint(number << PROTOBUF.wire_type_bits | wire_type)


def parse_fields(data: bytes) -> dict[int, FieldValue]:
    """The fields of a protobuf message by number. When a field comes twice, the last one counts."""
    fields: dict[int, FieldValue] = {}
    position = 0
    while position < len(data):
        key, position = read_varint(data, position=position)
        match key & PROTOBUF.wire_type_mask:
            case ProtobufWireType.VARINT:
                value, position = read_varint(data, position=position)
                fields[key >> PROTOBUF.wire_type_bits] = value
                continue
            case ProtobufWireType.BYTES:
                length, position = read_varint(data, position=position)
            case ProtobufWireType.FIXED64:
                length = PROTOBUF.fixed64_bytes
            case ProtobufWireType.FIXED32:
                length = PROTOBUF.fixed32_bytes
            case wire_type:
                raise ProtocolError(f"unsupported protobuf wire type {wire_type}")
        end = position + length
        if end > len(data):
            raise ProtocolError("the protobuf message is cut short")
        fields[key >> PROTOBUF.wire_type_bits] = data[position:end]
        position = end
    return fields


def parse_message[Message: BaseModel](
    data: bytes, *, field_numbers: type[IntEnum], model_class: type[Message]
) -> Message:
    """Read a protobuf message into its model. The enum names the model's fields and gives each one its number."""
    fields = parse_fields(data)
    return model_class.model_validate(
        {number.name.lower(): fields[number] for number in field_numbers if number in fields}
    )
