from pydantic import BaseModel

from async_imessage.errors import ProtocolError


class VarintFormat(BaseModel, frozen=True):
    """Seven bits of the number in each byte, the lowest first. The top bit says another byte follows."""

    bits_per_byte: int = 7
    value_mask: int = 0x7F
    continuation_bit: int = 0x80
    maximum_bytes: int = 10


VARINT = VarintFormat()


def encode_varint(value: int) -> bytes:
    output = bytearray()
    while value > VARINT.value_mask:
        output.append(value & VARINT.value_mask | VARINT.continuation_bit)
        value >>= VARINT.bits_per_byte
    output.append(value)
    return bytes(output)


def read_varint(data: bytes, *, position: int) -> tuple[int, int]:
    """The number at a position, and the position behind it."""
    value = 0
    for index, byte in enumerate(data[position : position + VARINT.maximum_bytes]):
        value |= (byte & VARINT.value_mask) << (index * VARINT.bits_per_byte)
        if not byte & VARINT.continuation_bit:
            return value, position + index + 1
    raise ProtocolError("a number in the data does not end")
