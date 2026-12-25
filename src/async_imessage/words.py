import struct
from collections.abc import Sequence

from async_imessage.configuration import BITS_PER_BYTE, WORDS

LITTLE_ENDIAN_WORD = struct.Struct("<I")
BIG_ENDIAN_WORD = struct.Struct(">I")


def byte_of(value: int, *, position: int) -> int:
    """The `position`-th byte of a word, the least significant first."""
    return (value >> (BITS_PER_BYTE * position)) & WORDS.byte_mask


def read_word(data: bytes | bytearray, *, at: int) -> int:
    """A little-endian word of `data` at `at`."""
    return LITTLE_ENDIAN_WORD.unpack_from(data, at)[0]


def read_big_endian_word(data: bytes, *, at: int) -> int:
    """A big-endian word of `data` at `at`."""
    return BIG_ENDIAN_WORD.unpack_from(data, at)[0]


def write_word(state: bytearray, *, at: int, value: int) -> None:
    """A little-endian word into `state` at `at`."""
    LITTLE_ENDIAN_WORD.pack_into(state, at, value & WORDS.word_mask)


def pack_words(words: Sequence[int]) -> bytes:
    """Words as the little-endian bytes they are kept as."""
    return struct.pack(f"<{len(words)}I", *(word & WORDS.word_mask for word in words))


def swap_bytes(value: int) -> int:
    """A word with its bytes the other way round."""
    return BIG_ENDIAN_WORD.unpack(LITTLE_ENDIAN_WORD.pack(value & WORDS.word_mask))[0]


def rotate_right(value: int, *, bits: int) -> int:
    """A word turned right by `bits`, kept unsigned."""
    value &= WORDS.word_mask
    return ((value >> bits) | (value << (WORDS.word_bits - bits))) & WORDS.word_mask


def rotate_left(value: int, *, bits: int) -> int:
    """A word turned left by `bits`, kept unsigned."""
    value &= WORDS.word_mask
    return ((value << bits) | (value >> (WORDS.word_bits - bits))) & WORDS.word_mask
