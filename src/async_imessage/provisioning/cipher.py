import functools
import hashlib
import importlib.resources
import struct
from collections.abc import Callable, Sequence
from enum import StrEnum

from pydantic import BaseModel, Field

from async_imessage.configuration import BITS_PER_BYTE, WORDS
from async_imessage.errors import ProtocolError
from async_imessage.provisioning.constants import ADI_CIPHER
from async_imessage.words import byte_of, pack_words, read_big_endian_word, read_word, swap_bytes, write_word

WORD_TABLE = struct.Struct(f"<{ADI_CIPHER.table_entries}I")
FOUR_WORDS = struct.Struct(f"<{ADI_CIPHER.lanes}I")


class ADITables(BaseModel, frozen=True):
    """The bundled ADI lookup tables and constants, loaded once."""

    tables: bytes = Field(repr=False)
    constants: bytes = Field(repr=False)

    def raw(self, address: int, *, length: int) -> bytes:
        """`length` bytes of the tables at `address`."""
        at = address - ADI_CIPHER.tables_base
        return self.tables[at : at + length]

    def constant(self, address: int) -> bytes:
        """Sixteen bytes of the constants at `address`."""
        at = address - ADI_CIPHER.constants_base
        return self.constants[at : at + ADI_CIPHER.constant_bytes]


@functools.cache
def load_adi_tables() -> ADITables:
    files = importlib.resources.files("async_imessage.provisioning")
    names = ADI_CIPHER.tables
    return ADITables(
        tables=files.joinpath(names.tables).read_bytes(),
        constants=files.joinpath(names.constants).read_bytes(),
    )


@functools.cache
def byte_table(address: int) -> bytes:
    """256 bytes of the tables at `address`."""
    return load_adi_tables().raw(address, length=ADI_CIPHER.table_entries)


@functools.cache
def word_table(address: int) -> tuple[int, ...]:
    """256 little-endian words of the tables at `address`."""
    return WORD_TABLE.unpack_from(load_adi_tables().tables, address - ADI_CIPHER.tables_base)


@functools.cache
def constant(address: int) -> bytes:
    """Sixteen bytes of the constants at `address`."""
    return load_adi_tables().constant(address)


@functools.cache
def constant_words(address: int) -> tuple[int, ...]:
    """The same sixteen bytes as four words."""
    return FOUR_WORDS.unpack_from(load_adi_tables().constants, address - ADI_CIPHER.constants_base)


def read_words(data: bytes | bytearray, *, at: int = 0) -> list[int]:
    """Four little-endian words of a block."""
    return list(FOUR_WORDS.unpack_from(data, at))


def fold_bytes(value: int) -> int:
    """The low byte of a sixteen-bit value folded with its high byte."""
    return (value ^ (value >> BITS_PER_BYTE)) & WORDS.byte_mask


def mix_word(word: int, *, tables: Sequence[tuple[int, ...]]) -> int:
    """One word through four word tables, one byte each: the mixing every round of these ciphers is made of."""
    return (
        tables[0][byte_of(word, position=0)]
        ^ tables[1][byte_of(word, position=1)]
        ^ tables[2][byte_of(word, position=2)]
        ^ tables[3][byte_of(word, position=3)]
    )


def mix_forward(state: Sequence[int], *, tables: Sequence[tuple[int, ...]], lane: int) -> int:
    """A lane's next word from four lanes: byte `k` of the lane `k` places after it."""
    return (
        tables[0][byte_of(state[lane], position=0)]
        ^ tables[1][byte_of(state[(lane + 1) % ADI_CIPHER.lanes], position=1)]
        ^ tables[2][byte_of(state[(lane + 2) % ADI_CIPHER.lanes], position=2)]
        ^ tables[3][byte_of(state[(lane + 3) % ADI_CIPHER.lanes], position=3)]
    )


def mix_backward(state: Sequence[int], *, tables: Sequence[tuple[int, ...]], lane: int) -> int:
    """The same from the lanes before it: byte `k` of the lane `k` places before it."""
    return (
        tables[0][byte_of(state[lane], position=0)]
        ^ tables[1][byte_of(state[(lane - 1) % ADI_CIPHER.lanes], position=1)]
        ^ tables[2][byte_of(state[(lane - 2) % ADI_CIPHER.lanes], position=2)]
        ^ tables[3][byte_of(state[(lane - 3) % ADI_CIPHER.lanes], position=3)]
    )


class MixDirection(StrEnum):
    """Which lanes a round's tables read: the ones after each lane, or the ones before it."""

    FORWARD = "forward"
    BACKWARD = "backward"


def run_nine_rounds(
    state: list[int],
    *,
    tables: Sequence[tuple[int, ...]],
    round_words_at: Sequence[int],
    direction: MixDirection,
) -> list[int]:
    """Nine rounds of a four-word state: each word mixed through the tables, then XORed with a word of the round's
    constants."""
    mix = mix_forward if direction == MixDirection.FORWARD else mix_backward
    for words_at in round_words_at:
        round_words = constant_words(words_at)
        state = [mix(state, tables=tables, lane=lane) ^ round_words[lane] for lane in range(ADI_CIPHER.lanes)]
    return state


def bytes_through_tables(word: int, *, tables: Sequence[tuple[bytes, int]]) -> int:
    """A word rebuilt byte by byte: each byte through one byte table, at the position the table is named with."""
    combined = 0
    for table, position in tables:
        combined |= table[byte_of(word, position=position)] << (8 * position)
    return combined


class ADISpim(BaseModel, frozen=True):
    """Apple's challenge: the part we decode, and the bytes our answer repeats."""

    payload: bytes = Field(repr=False)
    trailing: bytes = Field(repr=False)


class ADIPtm(BaseModel, frozen=True):
    """The encrypted provisioning, and the seed it was encrypted with."""

    seed: bytes
    payload: bytes = Field(repr=False)


class ProvisioningRandomness(BaseModel, frozen=True):
    """The random values our answer is built from. The client secret and the machine identifier stay the device's."""

    gate: bytes = Field(repr=False)
    client_secret: bytes = Field(repr=False)
    machine_identifier: bytes = Field(repr=False)
    initial_value: bytes = Field(repr=False)
    tail: bytes = Field(repr=False)


def draw_provisioning_randomness(draw_bytes: Callable[[int], bytes]) -> ProvisioningRandomness:
    return ProvisioningRandomness(
        gate=draw_bytes(ADI_CIPHER.client_secret_bytes),
        client_secret=draw_bytes(ADI_CIPHER.client_secret_bytes),
        machine_identifier=draw_bytes(ADI_CIPHER.machine_identifier_bytes),
        initial_value=draw_bytes(ADI_CIPHER.cpim_initial_value_bytes),
        tail=draw_bytes(ADI_CIPHER.cpim_tail_bytes),
    )


def parse_spim(data: bytes) -> ADISpim:
    """Read `[version][length][payload][trailing]`."""
    header = ADI_CIPHER.spim_header_bytes
    payload_bytes = ADI_CIPHER.spim_payload_bytes
    if len(data) < header:
        raise ProtocolError(f"invalid spim framing: {len(data)} bytes, fewer than the {header} of its header")
    payload_length = int.from_bytes(data[4:header], "big")
    if payload_length != payload_bytes or len(data) < header + payload_bytes:
        raise ProtocolError(
            f"invalid spim framing: the payload says {payload_length} bytes, not {payload_bytes}, "
            f"or the spim is cut short at {len(data)}"
        )
    return ADISpim(payload=data[header : header + payload_bytes], trailing=data[header + payload_bytes :])


def parse_ptm(data: bytes) -> ADIPtm:
    """Read `[version][seed][length][payload]`."""
    header = ADI_CIPHER.ptm_header_bytes
    seed_bytes = ADI_CIPHER.ptm_seed_bytes
    if len(data) < header:
        raise ProtocolError(f"invalid ptm framing: {len(data)} bytes, fewer than the {header} of its header")
    payload_length = int.from_bytes(data[header - WORDS.word_bytes : header], "big")
    if len(data) < header + payload_length:
        raise ProtocolError(f"invalid ptm framing: the payload says {payload_length} bytes, the ptm has fewer")
    return ADIPtm(
        seed=data[WORDS.word_bytes : WORDS.word_bytes + seed_bytes], payload=data[header : header + payload_length]
    )


def decode_spim(payload: bytes) -> bytes:
    """The 240-byte spim payload through fifteen blocks of nine rounds, each block's ingested words chained into the
    next block's last round."""
    third, second, first, fourth = (byte_table(address) for address in ADI_CIPHER.spim_ingest_tables)
    join = tuple(word_table(address) for address in ADI_CIPHER.join_tables)
    shifted = tuple(word_table(address) for address in ADI_CIPHER.shifted_join_tables)
    first_words = constant_words(ADI_CIPHER.spim_first_words)
    last_words = constant_words(ADI_CIPHER.spim_last_words)
    out = bytearray()
    chain = constant(ADI_CIPHER.spim_chain_start)
    for block_index in range(len(payload) // ADI_CIPHER.block_bytes):
        block = payload[ADI_CIPHER.block_bytes * block_index : ADI_CIPHER.block_bytes * (block_index + 1)]
        words = []
        for lane in range(ADI_CIPHER.lanes):
            at = WORDS.word_bytes * lane
            words.append(
                (third[block[at] ^ ADI_CIPHER.spim_ingest_xor[at]] << (BITS_PER_BYTE * 3))
                | (second[block[at + 1] ^ ADI_CIPHER.spim_ingest_xor[at + 1]] << (BITS_PER_BYTE * 2))
                | (first[block[at + 2] ^ ADI_CIPHER.spim_ingest_xor[at + 2]] << BITS_PER_BYTE)
                | fourth[block[at + 3] ^ ADI_CIPHER.spim_ingest_xor[at + 3]]
            )
        state = [words[lane] ^ first_words[lane] for lane in range(ADI_CIPHER.lanes)]
        for words_at in ADI_CIPHER.spim_round_words:
            round_words = constant_words(words_at)
            # Lane `i`'s result feeds into lane `(i + 1) % 4`.
            mixed = [mix_forward(state, tables=join, lane=lane) ^ round_words[lane] for lane in range(ADI_CIPHER.lanes)]
            state = [mixed[(lane + ADI_CIPHER.lanes - 1) % ADI_CIPHER.lanes] for lane in range(ADI_CIPHER.lanes)]
        chain_words = read_words(chain)
        out_words = [0] * ADI_CIPHER.lanes
        for source in range(ADI_CIPHER.lanes):
            target = (source + 1) % ADI_CIPHER.lanes
            out_words[target] = (
                shifted_join(state, tables=shifted, index=state[source], lane=target)
                ^ last_words[source]
                ^ chain_words[target]
            )
        out += pack_words(out_words)
        chain = bytes(
            constant_byte ^ ingested
            for constant_byte, ingested in zip(constant(ADI_CIPHER.spim_chain_words), pack_words(words), strict=True)
        )
    return bytes(out)


def shifted_join(state: Sequence[int], *, tables: Sequence[tuple[int, ...]], index: int, lane: int) -> int:
    """An index and a lane and the two after it, one byte of each, through four word tables."""
    return (
        tables[0][index & WORDS.byte_mask]
        ^ tables[1][byte_of(state[lane], position=1)]
        ^ tables[2][byte_of(state[(lane + 1) % ADI_CIPHER.lanes], position=2)]
        ^ tables[3][byte_of(state[(lane + 2) % ADI_CIPHER.lanes], position=3)]
    )


def ingest_block(block: bytes) -> list[int]:
    """A block's words, permuted and each XORed with a fixed word, then each through four word tables."""
    tables = tuple(word_table(address) for address in ADI_CIPHER.ingest_tables)
    words = read_words(block)
    sources = (
        words[2] ^ ADI_CIPHER.ingest_xor[0],
        words[3] ^ ADI_CIPHER.ingest_xor[1],
        words[0] ^ ADI_CIPHER.ingest_xor[2],
        words[1] ^ ADI_CIPHER.ingest_xor[3],
    )
    return [mix_word(source, tables=tables) for source in sources]


def build_session_context(payload: bytes) -> bytes:
    """The 0x28f0-byte context the session cipher works from, out of a spim payload. Sixty-four bytes derived from the
    decoded payload fill eight byte tables, and eight word tables are then built through the context's own tables, one
    argument each."""
    context = bytearray(ADI_CIPHER.session_context_bytes)
    decoded = decode_spim(payload)
    context[: len(decoded)] = decoded
    key_a = b"".join(constant(address) for address in ADI_CIPHER.session_first_constants)
    key_b = b"".join(constant(address) for address in ADI_CIPHER.session_second_constants)
    sboxes = tuple(byte_table(address) for address in ADI_CIPHER.session_key_tables)
    buffer = bytes(
        key_b[index] ^ sboxes[index % ADI_CIPHER.lanes][decoded[ADI_CIPHER.session_key_at + index] ^ key_a[index]]
        for index in range(ADI_CIPHER.session_key_bytes)
    )
    boxes = build_session_byte_tables(bytes(buffer[index] for index in ADI_CIPHER.session_signature))
    for box_index, box in enumerate(boxes):
        base = ADI_CIPHER.session_box_base + ADI_CIPHER.session_box_bytes * box_index
        context[base : base + ADI_CIPHER.table_entries] = box
    for row_index, (arguments_at, argument_xor, base, box_index, index_xor, value_xor) in enumerate(
        ADI_CIPHER.session_word_rows
    ):
        arguments = word_table(arguments_at)
        for entry in range(ADI_CIPHER.table_entries):
            argument = (
                ADI_CIPHER.session_first_argument
                if entry == 0 and row_index == 0
                else arguments[(entry ^ argument_xor) & WORDS.byte_mask]
            )
            value = map_session_word(argument, context=context) ^ value_xor
            if value != 0:
                write_word(context, at=base + WORDS.word_bytes * (boxes[box_index][entry] ^ index_xor), value=value)
    return bytes(context)


def build_session_byte_tables(signature: bytes) -> tuple[bytes, ...]:
    """Eight byte tables, in the order they sit in the context: four filled from folds of the signature, and four the
    folds scatter into, which may leave entries zero."""

    def fold(value: int, *, offset: int) -> int:
        folded = 0
        for bit in range(ADI_CIPHER.session_fold_bits):
            folded ^= signature[offset + bit] * (value & (1 << bit))
        return folded & WORDS.short_mask

    boxes = [bytearray(ADI_CIPHER.table_entries) for _ in range(2 * ADI_CIPHER.lanes)]
    for value in range(ADI_CIPHER.table_entries):
        first = 0
        for word, bit in ADI_CIPHER.session_fold_first:
            first ^= signature[word] * (value & (1 << bit))
        folds = [
            first & WORDS.short_mask,
            *(fold(value, offset=offset) for offset in ADI_CIPHER.session_fold_offsets),
        ]
        for fold_index, table, index_xor, value_xor, box in ADI_CIPHER.session_folded_rows:
            boxes[box][value] = byte_table(table)[fold_bytes(folds[fold_index]) ^ index_xor] ^ value_xor
        for fold_index, table, argument_xor, index_xor, value_xor, box in ADI_CIPHER.session_scattered_rows:
            index = byte_table(table)[value ^ argument_xor] ^ index_xor
            boxes[box][index & WORDS.byte_mask] = (fold_bytes(folds[fold_index]) ^ value_xor) & WORDS.byte_mask
    return tuple(bytes(box) for box in boxes)


def map_session_word(word: int, *, context: bytes | bytearray) -> int:
    """A word's four bytes through four of the context's byte tables."""
    return sum(
        context[base + byte_of(word, position=position)] << (BITS_PER_BYTE * position)
        for position, base in enumerate(ADI_CIPHER.encrypt_ingest_bases)
    )


def encrypt_session_blocks(data: bytes, *, context: bytes, initial_value: bytes | None) -> bytes:
    """Encrypt whole 16-byte blocks of `data` in CBC-like chaining; any trailing partial block is ignored."""
    initial = constant_words(ADI_CIPHER.encrypt_initial_words)
    if initial_value is None:
        state = list(initial)
    else:
        ingested = ingest_session_block(initial_value, context=context)
        state = [initial[lane] ^ ingested[lane] for lane in range(ADI_CIPHER.lanes)]
    out = bytearray()
    whole = len(data) - len(data) % ADI_CIPHER.block_bytes
    for start in range(0, whole, ADI_CIPHER.block_bytes):
        ingested = ingest_session_block(data[start : start + ADI_CIPHER.block_bytes], context=context)
        state = [
            state[lane] ^ ingested[lane] ^ read_word(context, at=key) ^ xor
            for lane, key, xor in zip(
                ADI_CIPHER.encrypt_first_lanes, ADI_CIPHER.encrypt_first_keys, ADI_CIPHER.encrypt_first_xor, strict=True
            )
        ]
        for round_index in range(ADI_CIPHER.rounds):
            round_words = constant_words(ADI_CIPHER.encrypt_round_words[round_index])
            base = (round_index + 1) * ADI_CIPHER.lanes
            keys = tuple(
                read_word(context, at=WORDS.word_bytes * (base + lane))
                for lane in (
                    (round_index + 3) % ADI_CIPHER.lanes,
                    round_index % ADI_CIPHER.lanes,
                    (round_index + 1) % ADI_CIPHER.lanes,
                    (round_index + 2) % ADI_CIPHER.lanes,
                )
            )
            next_state = [0] * ADI_CIPHER.lanes
            for lane in range(ADI_CIPHER.lanes):
                accumulator = round_words[lane] ^ keys[lane]
                for table_index in range(ADI_CIPHER.lanes):
                    source = state[
                        ADI_CIPHER.encrypt_permutation[(lane + ADI_CIPHER.lanes - table_index) % ADI_CIPHER.lanes]
                    ]
                    accumulator ^= read_word(
                        context,
                        at=ADI_CIPHER.encrypt_round_tables[table_index]
                        + WORDS.word_bytes * byte_of(source, position=table_index),
                    )
                next_state[lane] = accumulator
            state = [next_state[lane] for lane in ADI_CIPHER.encrypt_round_end_lanes]
        final_words = constant_words(ADI_CIPHER.encrypt_final_words)
        mixed = []
        for lane in range(ADI_CIPHER.lanes):
            accumulator = (
                read_word(context, at=ADI_CIPHER.encrypt_final_keys_at + WORDS.word_bytes * lane) ^ final_words[lane]
            )
            for table_index in range(ADI_CIPHER.lanes):
                source = state[
                    ADI_CIPHER.encrypt_permutation[(lane + ADI_CIPHER.lanes - table_index) % ADI_CIPHER.lanes]
                ]
                accumulator ^= read_word(
                    context,
                    at=ADI_CIPHER.encrypt_final_tables[table_index]
                    + WORDS.word_bytes * byte_of(source, position=table_index),
                )
            mixed.append(accumulator)
        for word in mixed:
            for table, base, xor, position in ADI_CIPHER.encrypt_output_rows:
                out.append(byte_table(table)[context[base + byte_of(word, position=position)] ^ xor])
        state = [
            mixed[2] ^ ADI_CIPHER.encrypt_chain_xor[0],
            mixed[3] ^ ADI_CIPHER.encrypt_chain_xor[1],
            mixed[0] ^ ADI_CIPHER.encrypt_chain_xor[2],
            mixed[1] ^ ADI_CIPHER.encrypt_chain_xor[3],
        ]
    return bytes(out)


def ingest_session_block(block: bytes, *, context: bytes | bytearray) -> list[int]:
    """Four big-endian words of the block, each XORed with a word and its bytes each with a byte, through four of the
    context's byte tables."""
    ingest_tables = tuple(byte_table(address) for address in ADI_CIPHER.encrypt_ingest_tables)
    out = []
    for _, offset in ADI_CIPHER.encrypt_ingest_order:
        word_xor, byte_xors = ADI_CIPHER.encrypt_ingest[offset]
        word = read_big_endian_word(block, at=offset) ^ word_xor
        out.append(
            sum(
                context[
                    ADI_CIPHER.encrypt_ingest_bases[position]
                    + (ingest_tables[position][byte_of(word, position=position)] ^ byte_xors[position])
                ]
                << (8 * position)
                for position in range(ADI_CIPHER.lanes)
            )
        )
    return out


def seal_client_secret(secret: bytes) -> bytes:
    """The 32-byte client secret sealed for the cpim, two blocks of nine rounds chained together."""
    first_box, second_box, third_box, fourth_box = (byte_table(address) for address in ADI_CIPHER.seal_ingest_tables)
    output_tables = tuple((byte_table(address), position) for address, position in ADI_CIPHER.seal_output_tables)
    round_tables = tuple(word_table(address) for address in ADI_CIPHER.seal_round_tables)
    previous_tables = tuple(word_table(address) for address in ADI_CIPHER.seal_previous_tables)
    chain_a, chain_b, chain_c, chain_d = ADI_CIPHER.seal_chain_start
    out = bytearray()
    for block_index in range(len(secret) // ADI_CIPHER.block_bytes):
        block = secret[ADI_CIPHER.block_bytes * block_index : ADI_CIPHER.block_bytes * (block_index + 1)]
        words = []
        for _, offset in ADI_CIPHER.encrypt_ingest_order:
            word = read_big_endian_word(block, at=offset) ^ ADI_CIPHER.seal_ingest[offset]
            words.append(
                (fourth_box[byte_of(word, position=3)] << (BITS_PER_BYTE * 3))
                | (second_box[byte_of(word, position=1)] << BITS_PER_BYTE)
                | (third_box[byte_of(word, position=2)] << (BITS_PER_BYTE * 2))
                | first_box[byte_of(word, position=0)]
            )
        state = [
            words[lane] ^ chain ^ xor
            for lane, chain, xor in zip(
                range(ADI_CIPHER.lanes), (chain_a, chain_b, chain_c, chain_d), ADI_CIPHER.seal_first_xor, strict=True
            )
        ]
        state = run_nine_rounds(
            state, tables=round_tables, round_words_at=ADI_CIPHER.seal_round_words, direction=MixDirection.BACKWARD
        )
        previous = [mix_backward(state, tables=previous_tables, lane=lane) for lane in range(ADI_CIPHER.lanes)]
        chain_a = previous[2] ^ ADI_CIPHER.seal_next_xor[0]
        chain_b = previous[3] ^ ADI_CIPHER.seal_next_xor[1]
        chain_c = previous[0] ^ ADI_CIPHER.seal_next_xor[2]
        chain_d = previous[1] ^ ADI_CIPHER.seal_next_xor[3]
        final_words = constant_words(ADI_CIPHER.seal_final_words)
        for lane in range(ADI_CIPHER.lanes):
            combined = bytes_through_tables(previous[lane] ^ final_words[lane], tables=output_tables)
            out += (combined ^ ADI_CIPHER.seal_output_xor[lane]).to_bytes(WORDS.word_bytes, "big")
    return bytes(out)


def map_spim_signature(block: bytes) -> bytes:
    """The spim's first sixteen trailing bytes through nine rounds, for the cpim's seal."""
    ingest_tables = tuple(
        (byte_table(address), position) for address, position in ADI_CIPHER.signature_map_ingest_tables
    )
    round_tables = tuple(word_table(address) for address in ADI_CIPHER.signature_map_round_tables)
    final_tables = tuple(word_table(address) for address in ADI_CIPHER.signature_map_final_tables)
    output_tables = tuple(
        (byte_table(address), position) for address, position in ADI_CIPHER.signature_map_output_tables
    )
    first_words = constant_words(ADI_CIPHER.signature_map_first_words)
    block_words = read_words(block)
    words = [
        swap_bytes(block_words[lane] ^ first_words[lane]) ^ ADI_CIPHER.signature_map_xor[lane]
        for lane in range(ADI_CIPHER.lanes)
    ]
    ingest_words = constant_words(ADI_CIPHER.signature_map_ingest_words)
    state = [
        bytes_through_tables(words[ADI_CIPHER.signature_map_permutation[lane]], tables=ingest_tables)
        ^ ingest_words[lane]
        for lane in range(ADI_CIPHER.lanes)
    ]
    state = run_nine_rounds(
        state, tables=round_tables, round_words_at=ADI_CIPHER.signature_map_round_words, direction=MixDirection.FORWARD
    )
    final_words = constant_words(ADI_CIPHER.signature_map_final_words)
    out = bytearray()
    for lane in range(ADI_CIPHER.lanes):
        mixed = final_words[lane] ^ mix_forward(state, tables=final_tables, lane=lane)
        out += (bytes_through_tables(mixed, tables=output_tables) ^ ADI_CIPHER.signature_map_output_xor[lane]).to_bytes(
            WORDS.word_bytes, "big"
        )
    return bytes(out)


def build_cpim(
    context: bytes,
    *,
    trailing: bytes,
    dsid: int,
    unix_seconds: int,
    randomness: ProvisioningRandomness,
) -> bytes:
    """Our answer to Apple's challenge: our random values and the time, encrypted, then a hash over them and part of
    the challenge."""
    if len(trailing) < ADI_CIPHER.cpim_trailing_end:
        raise ProtocolError(f"spim trailing {len(trailing)} bytes, need at least {ADI_CIPHER.cpim_trailing_end}")
    plain = b"".join(
        (
            ADI_CIPHER.client_secret_bytes.to_bytes(WORDS.word_bytes, "big"),
            seal_client_secret(randomness.client_secret),
            ADI_CIPHER.client_secret_bytes.to_bytes(WORDS.word_bytes, "big"),
            randomness.gate,
            randomness.machine_identifier,
            dsid.to_bytes(8, "big", signed=True),
            (unix_seconds & WORDS.word_mask).to_bytes(WORDS.word_bytes, "big"),
            (1).to_bytes(WORDS.word_bytes, "big"),
            randomness.tail,
        )
    )
    encrypted = encrypt_session_blocks(plain, context=context, initial_value=randomness.initial_value)
    seal = hashlib.sha256(
        encrypted + map_spim_signature(trailing[: ADI_CIPHER.cpim_trailing_at]) + ADI_CIPHER.cpim_seal_constant
    ).digest()
    return (
        ADI_CIPHER.cpim_version.to_bytes(WORDS.word_bytes, "big")
        + randomness.initial_value
        + len(encrypted).to_bytes(WORDS.word_bytes, "big")
        + encrypted
        + seal
        + trailing[ADI_CIPHER.cpim_trailing_at : ADI_CIPHER.cpim_trailing_end]
    )


def chained_words(words_at: Sequence[int]) -> tuple[int, ...]:
    """Ten words, in that order."""
    first, second, third, fourth = words_at
    return (*constant_words(first), *constant_words(second), third, fourth)


def chain_from_block(ingested: Sequence[int], *, chain_words: Sequence[int]) -> list[int]:
    """The next block's chaining, from this block's ingested words and the cipher's fixed words."""
    return [
        ingested[2] ^ chain_words[2],
        ingested[3] ^ chain_words[3],
        ingested[0] ^ chain_words[0],
        ingested[1] ^ chain_words[1],
    ]


def decrypt_ptm(data: bytes, *, key: bytes, seed: bytes) -> bytes:
    """The ptm's payload under the key the session sealed `tk` into, in blocks chained through the cipher's own first
    mixing, starting from the seed."""
    if not data or len(data) % ADI_CIPHER.block_bytes:
        raise ProtocolError(
            f"the ptm payload is {len(data)} bytes, not a non-empty multiple of {ADI_CIPHER.block_bytes}"
        )
    key_buffers, fourth_key = build_ptm_keys(key)
    round_tables = tuple(word_table(address) for address in ADI_CIPHER.ptm_round_tables)
    final_tables = tuple(word_table(address) for address in ADI_CIPHER.ptm_final_tables)
    output_tables = tuple((byte_table(address), position) for address, position in ADI_CIPHER.ptm_output_tables)
    ptm_chain_tables = tuple(word_table(address) for address in ADI_CIPHER.ptm_chain_tables)
    ptm_output_key_tables = tuple(word_table(address) for address in ADI_CIPHER.ptm_output_key_tables)
    fourth_key_words = read_words(fourth_key)
    fourth_key_permuted = [fourth_key_words[index] for index in ADI_CIPHER.ptm_key_permutation]
    first_words = constant_words(ADI_CIPHER.ptm_first_words)
    chain_words = constant_words(ADI_CIPHER.ptm_chain_words)
    final_words = constant_words(ADI_CIPHER.ptm_final_words)
    last_words = [read_word(buffer, at=ADI_CIPHER.key_last_word_at) for buffer in key_buffers]
    chaining = chain_from_block(ingest_block(seed), chain_words=chain_words)
    out = bytearray()
    for start in range(0, len(data), ADI_CIPHER.block_bytes):
        ingested = ingest_block(data[start : start + ADI_CIPHER.block_bytes])
        keys = [mix_word(last_words[lane], tables=ptm_output_key_tables) for lane in ADI_CIPHER.ptm_key_lanes]
        state = [ingested[lane] ^ first_words[lane] ^ keys[lane] for lane in range(ADI_CIPHER.lanes)]
        for round_index in range(ADI_CIPHER.rounds):
            round_words = constant_words(ADI_CIPHER.ptm_round_words[round_index])
            state = [
                round_words[lane]
                ^ mix_word(
                    read_word(
                        key_buffers[(lane + ADI_CIPHER.lanes - round_index) % ADI_CIPHER.lanes],
                        at=ADI_CIPHER.key_word_at - WORDS.word_bytes * round_index,
                    ),
                    tables=ptm_chain_tables,
                )
                ^ mix_forward(state, tables=round_tables, lane=lane)
                for lane in range(ADI_CIPHER.lanes)
            ]
        mixed = [
            mix_forward(state, tables=final_tables, lane=lane)
            ^ fourth_key_permuted[lane]
            ^ final_words[lane]
            ^ chaining[lane]
            for lane in range(ADI_CIPHER.lanes)
        ]
        chaining = chain_from_block(ingested, chain_words=chain_words)
        for lane in range(ADI_CIPHER.lanes):
            # Each output word is byte-swapped to big-endian when written into the output buffer.
            combined = bytes_through_tables(mixed[lane], tables=output_tables) ^ ADI_CIPHER.ptm_output_xor[lane]
            out += combined.to_bytes(WORDS.word_bytes, "big")
    return bytes(out)


def build_ptm_keys(key: bytes) -> tuple[tuple[bytes, ...], bytes]:
    """The four 48-byte key buffers and the sixteen bytes of a fifth key the ptm cipher takes, out of the key the
    session sealed `tk` into."""
    round_tables = tuple(word_table(address) for address in ADI_CIPHER.mix_round_tables)
    mixed = run_nine_rounds(
        mix_initial_key(key),
        tables=round_tables,
        round_words_at=ADI_CIPHER.mix_round_words,
        direction=MixDirection.FORWARD,
    )
    staged = mix_staged_words(mixed)
    keys = build_key_schedule(staged)
    return (
        (
            pack_key_buffer(derive_first_keys(keys, state=staged)),
            pack_key_buffer(derive_second_keys(keys, state=staged)),
            pack_key_buffer(derive_third_keys(keys, state=staged)),
            pack_key_buffer(derive_fourth_keys(keys)),
        ),
        pack_words(derive_fifth_words(staged)),
    )


def mix_initial_key(key: bytes) -> list[int]:
    """The key's words byte-swapped and XORed, each lane's coming byte by byte through four byte tables from the lane
    two before it."""
    tables = tuple((byte_table(address), position) for address, position in ADI_CIPHER.mix_tables)
    key_words = read_words(key)
    swapped = [swap_bytes(key_words[lane]) ^ ADI_CIPHER.mix_xor[lane] for lane in range(ADI_CIPHER.lanes)]
    final_words = constant_words(ADI_CIPHER.mix_words)
    return [
        bytes_through_tables(swapped[(ADI_CIPHER.lanes + 2 - lane) % ADI_CIPHER.lanes], tables=tables)
        ^ final_words[lane]
        for lane in range(ADI_CIPHER.lanes)
    ]


def mix_staged_words(state: Sequence[int]) -> list[int]:
    """The state through four word tables, then twice through four byte tables."""
    round_tables = tuple(word_table(address) for address in ADI_CIPHER.stage_round_tables)
    round_words = constant_words(ADI_CIPHER.stage_round_words)
    mixed = [mix_forward(state, tables=round_tables, lane=lane) ^ round_words[lane] for lane in range(ADI_CIPHER.lanes)]
    second_tables = tuple(byte_table(address) for address in ADI_CIPHER.stage_second_tables)
    third_tables = tuple(byte_table(address) for address in ADI_CIPHER.stage_third_tables)
    third_words = constant(ADI_CIPHER.stage_third_words)
    first = bytes(
        second_tables[index % ADI_CIPHER.lanes][byte] ^ ADI_CIPHER.stage_second_xor[index]
        for index, byte in enumerate(pack_words(mixed))
    )
    return read_words(
        bytes(third_tables[index % ADI_CIPHER.lanes][byte] ^ third_words[index] for index, byte in enumerate(first))
    )


def build_key_schedule(state: Sequence[int]) -> list[int]:
    """Ten words, each the running XOR of the last one and a mix of the schedule's words, the state and the words
    already made."""
    tables = tuple(word_table(address) for address in ADI_CIPHER.schedule_tables)
    first_words = chained_words(ADI_CIPHER.schedule_first_words)
    second_words = chained_words(ADI_CIPHER.schedule_second_words)
    keys = [0] * ADI_CIPHER.schedule_key_words
    accumulator = state[0]
    for round_index in range(ADI_CIPHER.schedule_key_words):
        mixed = first_words[round_index] ^ state[1]
        if round_index % 2 == ADI_CIPHER.schedule_odd:
            mixed ^= state[2]
        if ((round_index + ADI_CIPHER.lanes - 1) & 3) <= ADI_CIPHER.schedule_folded_until:
            mixed ^= state[3]
        for folded in range(1, ADI_CIPHER.schedule_folded_keys + 1):
            if round_index >= folded and ((round_index - folded) & 3) <= ADI_CIPHER.schedule_folded_until:
                mixed ^= keys[folded - 1]
        if (
            round_index >= ADI_CIPHER.schedule_seventh_round
            and ((round_index - ADI_CIPHER.schedule_seventh_round) & 3) != ADI_CIPHER.schedule_skipped_lane
        ):
            mixed ^= keys[6]
        if round_index >= ADI_CIPHER.schedule_last_two_rounds:
            mixed ^= keys[7]
        if round_index == ADI_CIPHER.schedule_last_round:
            mixed ^= keys[8]
        accumulator ^= mix_word(mixed, tables=tables) ^ second_words[round_index]
        keys[round_index] = accumulator
    return keys


def derive_first_keys(keys: Sequence[int], *, state: Sequence[int]) -> list[int]:
    """Ten words from two folds of the schedule's words, the state and ten constants."""
    words = chained_words(ADI_CIPHER.first_key_words)
    fold_a = keys[0] ^ keys[1] ^ keys[2] ^ keys[3]
    fold_b = fold_a ^ keys[4] ^ keys[5] ^ keys[6] ^ keys[7]
    out = []
    for index in range(ADI_CIPHER.schedule_key_words):
        value = (fold_b if index >= ADI_CIPHER.first_key_second_fold_from else fold_a) ^ state[3] ^ words[index]
        for folded in ADI_CIPHER.first_key_folds[index]:
            value ^= keys[folded]
        out.append(value)
    return out


def derive_second_keys(keys: Sequence[int], *, state: Sequence[int]) -> list[int]:
    """Ten words from alternating folds of the schedule's even and odd words, the state and four constants of its
    own."""
    third_word = state[2]
    fourth_word = state[3]
    first_folds = (
        keys[0] ^ third_word ^ fourth_word,
        keys[1] ^ third_word,
        keys[0] ^ keys[2] ^ third_word ^ fourth_word,
        keys[1] ^ keys[3] ^ third_word,
    )
    second_folds = (
        keys[0] ^ keys[2] ^ keys[4] ^ third_word ^ fourth_word,
        keys[1] ^ keys[3] ^ keys[5] ^ third_word,
        keys[0] ^ keys[2] ^ keys[4] ^ keys[6] ^ third_word ^ fourth_word,
        keys[1] ^ keys[3] ^ keys[5] ^ keys[7] ^ third_word,
    )
    first = constant_words(ADI_CIPHER.second_key_first_words)
    second = constant_words(ADI_CIPHER.second_key_second_words)
    out = [first_folds[lane] ^ first[lane] for lane in range(ADI_CIPHER.lanes)]
    out += [second_folds[lane] ^ second[lane] for lane in range(ADI_CIPHER.lanes)]
    out.append(
        (keys[0] ^ keys[2] ^ keys[4] ^ keys[6] ^ keys[8] ^ third_word ^ fourth_word) ^ ADI_CIPHER.second_key_last_xor[0]
    )
    out.append((keys[1] ^ keys[3] ^ keys[5] ^ keys[7] ^ keys[9] ^ third_word) ^ ADI_CIPHER.second_key_last_xor[1])
    return out


def derive_third_keys(keys: Sequence[int], *, state: Sequence[int]) -> list[int]:
    """Ten words, each a fold of the schedule's words and one of four folds of the state."""
    words = chained_words(ADI_CIPHER.third_key_words)
    state_folds = (state[1] ^ state[2] ^ state[3], state[1] ^ state[3], state[1] ^ state[2], state[1])
    out = []
    for index in range(ADI_CIPHER.schedule_key_words):
        chain = state_folds[index & 3]
        for folded in range(index + 1):
            if ((index - folded) & 3) <= ADI_CIPHER.schedule_folded_until:
                chain ^= keys[folded]
        out.append(chain ^ words[index])
    return out


def derive_fourth_keys(keys: Sequence[int]) -> list[int]:
    """The schedule's words, the first eight XORed with eight constants and the last two with two more."""
    first = constant_words(ADI_CIPHER.fourth_key_first_words)
    second = constant_words(ADI_CIPHER.fourth_key_second_words)
    return [
        *(keys[lane] ^ first[lane] for lane in range(ADI_CIPHER.lanes)),
        *(keys[ADI_CIPHER.lanes + lane] ^ second[lane] for lane in range(ADI_CIPHER.lanes)),
        keys[8] ^ ADI_CIPHER.fourth_key_last_xor[0],
        keys[9] ^ ADI_CIPHER.fourth_key_last_xor[1],
    ]


def derive_fifth_words(state: Sequence[int]) -> list[int]:
    """Four words, each the state's XORed with a constant and put through `outgen`."""
    words = constant_words(ADI_CIPHER.fifth_key_words)
    tables = tuple(word_table(address) for address in ADI_CIPHER.ptm_output_key_tables)
    return [mix_word(state[lane] ^ words[lane], tables=tables) for lane in range(ADI_CIPHER.lanes)]


def pack_key_buffer(words: Sequence[int]) -> bytes:
    """Ten words and eight zero bytes."""
    return pack_words(words).ljust(ADI_CIPHER.key_buffer_bytes, b"\x00")
