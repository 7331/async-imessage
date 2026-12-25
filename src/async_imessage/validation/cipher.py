import importlib.resources
import struct
from collections.abc import Sequence
from functools import cache, reduce
from operator import xor

from pydantic import BaseModel, Field

from async_imessage.configuration import BITS_PER_BYTE, WORDS
from async_imessage.errors import ProtocolError
from async_imessage.validation.constants import NAC, NACWordRows, SignatureOpcode
from async_imessage.words import LITTLE_ENDIAN_WORD, read_word, write_word

LITTLE_ENDIAN_SHORT = struct.Struct("<H")
LITTLE_ENDIAN_LONG = struct.Struct("<Q")


class NACTables(BaseModel, frozen=True):
    """Bundled Absinthe/NAC lookup tables for request encryption, key establishment, and signing."""

    request: bytes = Field(repr=False)
    signature_seeds: bytes = Field(repr=False)
    signature: bytes = Field(repr=False)
    program: bytes = Field(repr=False)
    constants: bytes = Field(repr=False)
    cached_program_words: tuple[int, ...] = Field(repr=False)

    def request_word(self, offset: int, *, index: int) -> int:
        """A little-endian 32-bit integer out of the request's tables: the `index`-th from `offset`."""
        return LITTLE_ENDIAN_WORD.unpack_from(self.request, offset + WORDS.word_bytes * index)[0]

    def signature_long(self, offset: int, *, index: int) -> int:
        """A little-endian 64-bit integer out of the signer's tables: the `index`-th from `offset`."""
        return LITTLE_ENDIAN_LONG.unpack_from(self.signature, offset + NAC.long_bytes * index)[0]

    def signature_short(self, offset: int, *, index: int) -> int:
        """A little-endian 16-bit integer out of the signer's tables: the `index`-th from `offset`."""
        return LITTLE_ENDIAN_SHORT.unpack_from(self.signature, offset + 2 * index)[0]

    def signature_word(self, offset: int, *, index: int) -> int:
        """A little-endian 32-bit integer out of the signer's tables: the `index`-th from `offset`."""
        return LITTLE_ENDIAN_WORD.unpack_from(self.signature, offset + WORDS.word_bytes * index)[0]

    def program_words(self) -> tuple[int, ...]:
        """The signer's little program, as the signed 32-bit words it is made of."""
        return self.cached_program_words


@cache
def load_nac_tables() -> NACTables:
    """Load the bundled NAC lookup tables once and cache unpacked views."""
    files = importlib.resources.files("async_imessage.validation")
    names = NAC.tables
    program = files.joinpath(names.program).read_bytes()
    return NACTables(
        request=files.joinpath(names.request).read_bytes(),
        signature_seeds=files.joinpath(names.signature_seeds).read_bytes(),
        signature=files.joinpath(names.signature).read_bytes(),
        program=program,
        constants=files.joinpath(names.constants).read_bytes(),
        cached_program_words=struct.unpack(f"<{len(program) // WORDS.word_bytes}i", program),
    )


def read_table(tables: bytes, *, at: int) -> bytes:
    """One byte table of `tables`: its `NAC.table_entries` bytes from `at`."""
    return tables[at : at + NAC.table_entries]


def build_key_schedule(key: bytes, *, sbox: bytes, rcon: bytes) -> list[int]:
    """The AES-style expansion of four little-endian words into eleven round keys, every fourth word rotated by a byte,
    put through `sbox`, and mixed with the next of `rcon`."""
    words = [
        int.from_bytes(key[at : at + WORDS.word_bytes], "little") for at in range(0, NAC.key_bytes, WORDS.word_bytes)
    ]
    rcon_index = 1
    for index in range(NAC.cipher_lanes, NAC.key_schedule_words):
        value = words[index - 1]
        if index % NAC.cipher_lanes == 0:
            value = (value >> BITS_PER_BYTE) | ((value << (BITS_PER_BYTE * 3)) & WORDS.word_mask)
            value = sum(
                sbox[(value >> (BITS_PER_BYTE * position)) & WORDS.byte_mask] << (BITS_PER_BYTE * position)
                for position in range(NAC.cipher_lanes)
            )
            value ^= rcon[rcon_index]
            rcon_index += 1
        words.append(words[index - NAC.cipher_lanes] ^ value)
    return words


def pack_key_schedule(words: Sequence[int]) -> bytes:
    return b"".join(word.to_bytes(WORDS.word_bytes, "little") for word in words)


def build_request_round_keys(key: bytes) -> bytes:
    """The round keys the request's field is sealed under, from a key put through the whitening table first."""
    request = load_nac_tables().request
    scrambled = bytes(request[NAC.request_whitening_at + byte] for byte in key)
    return pack_key_schedule(
        build_key_schedule(
            scrambled,
            sbox=read_table(request, at=NAC.request_sbox_at),
            rcon=read_table(request, at=NAC.request_rcon_at),
        )
    )


def build_session_round_keys(key: bytes) -> bytes:
    """The round keys Apple's answer is opened under, each word of rounds one to nine put through four tables of its
    own."""
    tables = load_nac_tables()
    request = tables.request
    words = build_key_schedule(
        key,
        sbox=read_table(request, at=NAC.establishment_sbox_at),
        rcon=read_table(request, at=NAC.establishment_rcon_at),
    )
    for round_index in range(1, NAC.cipher_rounds):
        for lane in range(NAC.cipher_lanes):
            index = NAC.cipher_lanes * round_index + lane
            value = words[index]
            words[index] = reduce(
                xor,
                (
                    tables.request_word(at, index=(value >> (BITS_PER_BYTE * position)) & WORDS.byte_mask)
                    for position, at in NAC.establishment_word_tables
                ),
                0,
            )
    return pack_key_schedule(words)


def require_block_aligned(data: bytes, *, what: str) -> None:
    if len(data) % NAC.block_bytes:
        raise ProtocolError(f"{what} is {len(data)} bytes, not a multiple of {NAC.block_bytes}")


def encrypt_cbc(data: bytes, *, initial_value: bytes, round_keys: bytes) -> bytes:
    """The request's cipher in CBC, every state byte whitened, mixed through four tables a round, and put through a
    final permutation."""
    require_block_aligned(data, what="the cipher's input")
    tables = load_nac_tables()
    final = read_table(tables.request, at=NAC.request_final_table_at)
    out = bytearray()
    chain = initial_value
    for start in range(0, len(data), NAC.block_bytes):
        block = data[start : start + NAC.block_bytes]
        state = [block[at] ^ chain[at] ^ round_keys[at] for at in NAC.whitening]
        for round_index in range(1, NAC.cipher_rounds):
            key_at = NAC.block_bytes * round_index
            mixed = [0] * NAC.cipher_lanes
            for lane in range(NAC.cipher_lanes):
                mixed[lane] = reduce(
                    xor,
                    (
                        tables.request_word(at, index=state[NAC.round_inputs[NAC.cipher_lanes * lane + lane_index]])
                        for lane_index, at in enumerate(NAC.request_word_tables)
                    ),
                    0,
                )
            for index in range(NAC.block_bytes):
                position = NAC.round_output_bytes[index]
                byte = (
                    mixed[NAC.round_output_words[index]] >> (BITS_PER_BYTE * (NAC.cipher_lanes - 1 - position))
                ) & WORDS.byte_mask
                state[index] = byte ^ round_keys[key_at + NAC.whitening[index]]
        encrypted = bytes(
            final[state[at]] ^ round_keys[NAC.final_round_keys_at + index]
            for index, at in enumerate(NAC.final_permutation)
        )
        out += encrypted
        chain = encrypted
    return bytes(out)


def decrypt_cbc(ciphertext: bytes, *, initial_value: bytes, round_keys: bytes) -> bytes:
    """The establishment's cipher, the request's run backwards through four tables of its own."""
    require_block_aligned(ciphertext, what="the cipher's input")
    tables = load_nac_tables()
    final = read_table(tables.request, at=NAC.establishment_final_table_at)
    out = bytearray()
    chain = initial_value
    for start in range(0, len(ciphertext), NAC.block_bytes):
        block = ciphertext[start : start + NAC.block_bytes]
        state = bytearray(block)
        for round_offset in range(NAC.final_round_keys_at, NAC.block_bytes, -NAC.block_bytes):
            source = [state[index] ^ round_keys[round_offset + index] for index in range(NAC.block_bytes)]
            mixed = [0] * NAC.cipher_lanes
            for lane in range(NAC.cipher_lanes):
                for table_index in range(NAC.cipher_lanes):
                    number = NAC.decrypt_round[8 * lane + 2 * table_index]
                    selector = NAC.decrypt_round[8 * lane + 2 * table_index + 1]
                    mixed[lane] ^= tables.request_word(NAC.decrypt_tables[number], index=source[selector])
            for lane in range(NAC.cipher_lanes):
                state[NAC.cipher_lanes * lane : NAC.cipher_lanes * lane + WORDS.word_bytes] = mixed[lane].to_bytes(
                    WORDS.word_bytes, "little"
                )
        plain = bytes(
            (final[(state[at] ^ round_keys[NAC.block_bytes + at]) & WORDS.byte_mask] ^ chain[index] ^ round_keys[index])
            & WORDS.byte_mask
            for index, at in enumerate(NAC.decrypt_permutation)
        )
        out += plain
        chain = block
    return bytes(out)


def combine_key_bytes(first_index: int, *, second_index: int) -> int:
    """Combine two indices through three 512-entry tables; out-of-range indices raise rather than wrap."""
    if not (0 <= first_index < NAC.key_table_bytes and 0 <= second_index < NAC.key_table_bytes):
        raise ProtocolError("the signature's tables were asked for an entry outside them")
    signature = load_nac_tables().signature
    first = signature[NAC.key_first_table_at + first_index] ^ NAC.key_table_xor
    second = signature[NAC.key_first_table_at + second_index] ^ NAC.key_table_xor
    below_first = NAC.key_table_bias if first < NAC.key_table_low_mark else 0
    below_second = NAC.key_table_bias if second < NAC.key_table_low_mark else 0
    reach = (
        (NAC.key_table_bias if first >= NAC.key_table_low_mark else 0) + first - NAC.key_table_bias
    ) ^ WORDS.byte_mask
    third_index = (second + below_second + reach) % NAC.key_table_bytes
    third = signature[NAC.key_second_table_at + third_index] ^ NAC.key_table_xor
    below_third = NAC.key_table_bias if third < NAC.key_table_high_mark else 0
    fourth = below_third + first + below_first + third - NAC.key_table_offset
    return signature[NAC.key_third_table_at + (fourth % NAC.key_table_bytes)]


def fold_step(previous: int, *, value: int) -> int:
    """One byte of the run's chain from the last one and a byte of the blob."""
    if previous == 0:
        return value
    if value == 0:
        return previous
    if previous == value:
        return 0
    return combine_key_bytes(value, second_index=previous)


def reduce_chain_value(value: int) -> int:
    """`value` plus a quotient times the modulus, as the low 64 bits."""
    quotient = (value * NAC.chain_multiplier) >> NAC.chain_shift
    return (value + quotient * NAC.chain_modulus) & NAC.long_mask


def build_chain(body: bytes) -> list[int]:
    """Thirteen words the body's last bytes are hashed into, each the last one squared and added one to, under 2^64 -
    2^32 + 1."""
    chain = [0] * NAC.chain_length
    chain[0] = sum(
        (body[first] ^ body[second]) << (BITS_PER_BYTE * (NAC.cipher_lanes - 1 - position))
        for position, (first, second) in enumerate(NAC.chain_body_positions)
    )
    for index in range(1, NAC.chain_length):
        previous = chain[index - 1]
        chain[index] = reduce_chain_value((((previous * previous) & NAC.long_mask) + 1) & NAC.long_mask)
    return chain


def build_chain_masks(chain: Sequence[int]) -> int:
    """One bit in each byte of a 32-bit word, at the place the first four words name."""
    bits = NAC.chain_bit_mask
    return sum(1 << ((chain[position] & bits) + BITS_PER_BYTE * position) for position in range(NAC.cipher_lanes))


def build_value_table(body: bytes) -> list[int]:
    """The 256 words the body's chain spreads into, a base and the next eight words of the chain."""
    chain = build_chain(body)
    base = build_chain_masks(chain) ^ (chain[NAC.chain_length - 1] & WORDS.word_mask)
    table = [0] * NAC.table_entries
    for index in range(NAC.table_entries):
        value = base
        for bit in range(8):
            if index & (1 << bit):
                value ^= chain[4 + bit] & WORDS.word_mask
        table[index] = value
    return table


def scatter_body(body: bytes) -> tuple[int, bytearray]:
    """How many bytes the body asks for, and them, each a byte of the body picked by the body."""
    high_pair, low_pair = NAC.scatter_count_positions
    count = ((body[high_pair[0]] ^ body[high_pair[1]]) << BITS_PER_BYTE) | (body[low_pair[0]] ^ body[low_pair[1]])
    body_bytes = NAC.validation_body_bytes
    return count, bytearray(
        body[(NAC.scatter_pick_multiplier * body[index % body_bytes] + index + NAC.scatter_pick_shift) % body_bytes]
        for index in range(count)
    )


def build_divisor(body: bytes) -> bytes:
    """176 two-bit values the body decides, one per entry of the key map."""
    out = bytearray(NAC.key_map_bytes)
    first_row, second_row, third_row, fourth_row = NAC.divisor_body_rows
    columns = NAC.cipher_lanes
    for index in range(NAC.key_map_rows):
        quarter = index >> 2
        base = NAC.divisor_bases[index & 3]
        for column in range(columns):
            at = columns * column + quarter
            first_modulus, second_modulus, third_modulus = (base + addend for addend in NAC.divisor_modulo_addends)
            mask = NAC.divisor_value_mask
            out[NAC.key_map_columns * index + column] = (
                body[first_row + at] ^ body[second_row + at]
            ) % first_modulus & mask
            out[NAC.key_map_columns * index + columns + column] = (
                body[third_row + at] ^ body[first_row + at]
            ) % second_modulus & mask
            if column < columns - 1:
                out[NAC.key_map_columns * index + 2 * columns + column] = (
                    body[fourth_row + at] ^ body[first_row + at]
                ) % third_modulus & mask
    return bytes(out)


def read_key_step(key_byte: int) -> int:
    """How many bytes a step reads for each of the key map's three bytes."""
    if key_byte == NAC.key_byte_long:
        return NAC.key_step_long
    if key_byte == NAC.key_byte_medium:
        return NAC.key_step_medium
    if key_byte == NAC.key_byte_short:
        return NAC.key_step_short
    raise ProtocolError(f"the signature's key map holds {key_byte:#x}, not one of 0x01, 0x18 and 0x24")


def replace_key_byte(entry: int) -> tuple[int, int]:
    """The two-bit entry as one of the key map's bytes, and the weight it adds."""
    match entry:
        case 0 | 1:
            return NAC.key_byte_medium, 3
        case 2:
            return NAC.key_byte_long, 5
        case _:
            return NAC.key_byte_short, 1


def build_key_map(divisor: bytes, *, cursor: int) -> bytes:
    """The divisor turned into the three bytes the steps are read by, each column's weights brought down to 32 or less,
    walking from the row `cursor` names."""
    out = bytearray(divisor)
    for column in range(NAC.key_map_columns):
        weight = 0
        for row in range(NAC.key_map_rows):
            at = NAC.key_map_columns * row + column
            out[at], added = replace_key_byte(out[at])
            weight += added
        step = 0
        while weight > NAC.key_map_weight_maximum:
            at = NAC.key_map_columns * ((cursor + NAC.key_map_row_stride * step) & NAC.key_map_row_mask) + column
            if out[at] == NAC.key_byte_long:
                weight -= 4
                out[at] = NAC.key_byte_short
            elif out[at] == NAC.key_byte_medium:
                weight -= 2
                out[at] = NAC.key_byte_short
            step += 1
    return bytes(out)


def build_permutations(table: Sequence[int]) -> tuple[list[int], list[int]]:
    """The value table spread into two permutations, one for each half of the signature's state."""
    signature = load_nac_tables().signature
    first_at, second_at, third_at = NAC.permutation_tables
    first_table = read_table(signature, at=first_at)
    second_table = read_table(signature, at=second_at)
    third_table = read_table(signature, at=third_at)
    first = [0] * NAC.table_entries
    second = [0] * NAC.table_entries
    for index in range(NAC.table_entries):
        value = table[index]
        first[second_table[first_table[index] ^ NAC.key_table_xor]] = value
        second[third_table[index] ^ second_table[index]] = value
    return first, second


def build_key_bytes(body: bytes, *, key_map: bytes) -> bytes:
    """The 544 bytes of key the body and the key map decide, two bytes for each of the map's 144 places."""
    tables = load_nac_tables()
    mixed = tables.signature[NAC.key_mix_table_at : NAC.key_mix_table_at + NAC.key_mix_table_bytes]
    out = bytearray(NAC.signature_key_bytes)
    carried = 0
    body_bytes = NAC.validation_body_bytes
    for group in range(NAC.key_groups):
        chunk = tables.signature_short(NAC.key_chunk_at, index=group)
        skip = tables.signature_short(NAC.key_skip_at, index=group)
        row_offset = NAC.key_mix_row_bytes * group
        cumulative = 0
        for column in range(NAC.key_group_columns):
            step_length = read_key_step(key_map[1 + group + NAC.key_map_columns * column])
            base = skip + cumulative
            first_index = (carried + base) % body_bytes
            second_index = (skip + 1 + cumulative + first_index) % body_bytes
            total = (body[first_index] + body[second_index]) & WORDS.byte_mask
            at = tables.signature_seeds[column] + chunk
            out[at] = total
            from_table = 0
            from_body = 0
            for index in range(step_length):
                from_table ^= mixed[
                    row_offset + NAC.key_mix_column_bytes * column + ((cumulative + index) & NAC.key_mix_column_mask)
                ]
                from_body ^= body[base + index]
            out[at + 1] = ((from_table ^ from_body) - total) & WORDS.byte_mask
            carried = second_index
            cumulative += step_length
    return bytes(out)


def copy_body_words(body: bytes, *, state: bytearray) -> None:
    """Copy fourteen table-mapped words from `body` into the signature state."""
    tables = load_nac_tables()
    for index in range(NAC.copied_body_words):
        source = NAC.block_bytes * tables.signature_long(NAC.body_word_source_at, index=index)
        at = NAC.key_bytes_at + tables.signature_long(NAC.body_word_destination_at, index=index)
        state[at : at + NAC.block_bytes] = body[source : source + NAC.block_bytes]


def write_mapped_words(
    body: bytes, *, key_map: bytes, table: Sequence[int], flags: int, state: bytearray, rows: NACWordRows
) -> None:
    """Populate state words for each non-short row in one half of the key map."""
    tables = load_nac_tables()
    mix_table = tables.signature[rows.mix_table_at : rows.mix_table_at + NAC.key_table_bytes]
    position = 0
    for row in range(NAC.key_map_rows):
        key_byte = key_map[rows.map_at + NAC.key_map_columns * row]
        count = read_key_step(key_byte)
        if key_byte != NAC.key_byte_short:
            value = 0
            for index in range(count):
                value ^= (
                    body[rows.body_at + position + index]
                    ^ mix_table[NAC.key_mix_column_bytes * row + ((position + index) & NAC.key_mix_column_mask)]
                )
            destination = rows.words_at + WORDS.word_bytes * tables.signature_long(rows.longs_at, index=row)
            write_word(state, at=destination, value=flags ^ table[value])
        position += count


def write_short_first_words(*, key_map: bytes, state: bytearray) -> None:
    """Populate state words for short-form rows in the first half of the key map."""
    tables = load_nac_tables()
    for row in range(NAC.key_map_rows):
        if key_map[NAC.key_map_first_at + NAC.key_map_columns * row] == NAC.key_byte_short:
            destination = NAC.first_word_rows.words_at + WORDS.word_bytes * tables.signature_long(
                NAC.first_word_rows.longs_at, index=row
            )
            for byte in range(WORDS.word_bytes):
                row_bytes = WORDS.word_bytes * row
                state[destination + byte] = (
                    state[NAC.short_first_source_at + row_bytes + byte]
                    ^ state[NAC.short_row_source_at + (row_bytes & NAC.short_row_mask) + byte]
                )


def write_short_second_words(*, key_map: bytes, state: bytearray) -> None:
    """Populate state words for short-form rows in the second half of the key map."""
    tables = load_nac_tables()
    for row in range(NAC.key_map_rows):
        if key_map[NAC.key_map_second_at + NAC.key_map_columns * row] == NAC.key_byte_short:
            skipped = row + (
                0 if row < NAC.second_word_skip_one_from_row else 1 if row < NAC.second_word_skip_two_from_row else 2
            )
            destination = NAC.second_word_rows.words_at + WORDS.word_bytes * tables.signature_long(
                NAC.second_word_rows.longs_at, index=row
            )
            for byte in range(WORDS.word_bytes):
                state[destination + byte] = (
                    state[NAC.short_second_source_at + WORDS.word_bytes * skipped + byte]
                    ^ state[NAC.short_row_source_at + WORDS.word_bytes * (skipped % NAC.cipher_lanes) + byte]
                )


def build_selector_word(state: bytearray, *, base: int, group: int) -> int:
    """Four bytes of the sixth step of `phase_bcde`: each the key byte a mask table picks, less one of the key bytes
    beside it."""
    value = 0
    for byte in range(NAC.cipher_lanes):
        index = base + NAC.selector_group_bytes * group + byte
        selected = ((index | NAC.selector_index_or) + NAC.selector_index_add) & NAC.mask_tables[byte]
        beside = NAC.short_second_source_at + NAC.selector_group_bytes * group + base + byte
        value |= (state[NAC.key_bytes_at + selected] ^ state[beside]) << (BITS_PER_BYTE * byte)
    return value


def write_selectors(*, state: bytearray) -> None:
    """Derive the 36 selector words from key bytes through the mask tables."""
    for base in range(0, NAC.selector_group_bytes, WORDS.word_bytes):
        for group in range(NAC.cipher_lanes):
            word = build_selector_word(state, base=base, group=group)
            write_word(state, at=NAC.selectors_at + WORDS.word_bytes * (base + group), value=word)


def write_differences(*, state: bytearray) -> None:
    """Compute the 16 per-round difference bytes from the key bytes."""
    first_register = 7
    second_register = 0
    third_register = 2
    for index in range(NAC.differences_count):
        doubled = 2 * index
        fourth = (
            (first_register & NAC.differences_register_mask)
            + NAC.differences_fourth_add
            - ((~doubled) & NAC.differences_fourth_not_mask)
        )
        first_index = (fourth & NAC.differences_fourth_index_mask) ^ NAC.differences_first_index_xor
        second_index = (
            (third_register & NAC.differences_register_mask)
            + ((second_register & NAC.differences_second_register_mask) ^ NAC.differences_second_register_xor)
            + NAC.differences_second_add
        ) & NAC.differences_second_index_mask
        second_index ^= NAC.differences_second_index_xor
        high = state[NAC.key_bytes_at + first_index] ^ state[NAC.key_bytes_at + (fourth ^ NAC.differences_fourth_add)]
        low = (
            state[NAC.key_bytes_at + (second_index | NAC.differences_second_low_or)]
            ^ state[NAC.key_bytes_low_source_at + second_index]
        )
        state[NAC.differences_at + index] = (high - low) & WORDS.byte_mask
        first_register += 3
        second_register += 6
        third_register += NAC.differences_third_register_step


def run_phase(body: bytes, *, key_map: bytes, table: Sequence[int], flags: int, state: bytearray) -> None:
    """The body and the value table written into the state behind the key map, then the selectors and the
    differences."""
    copy_body_words(body, state=state)
    write_mapped_words(body, key_map=key_map, table=table, flags=flags, state=state, rows=NAC.first_word_rows)
    write_short_first_words(key_map=key_map, state=state)
    write_mapped_words(body, key_map=key_map, table=table, flags=0, state=state, rows=NAC.second_word_rows)
    write_short_second_words(key_map=key_map, state=state)
    write_selectors(state=state)
    write_differences(state=state)


def scatter_mutated(body: bytes, *, table: Sequence[int], masks: int) -> tuple[int, bytearray]:
    """The scattered bytes with one byte per table value written over them, where the masks say."""
    count, scattered = scatter_body(body)
    value = NAC.scatter_value_start
    for index, entry in enumerate(table):
        position = ((entry ^ masks) & ~masks & WORDS.word_mask) % count
        scattered[position] = (value ^ NAC.scatter_value_xor) & WORDS.byte_mask
        next_value = (2 * (index + 1)) & WORDS.byte_mask
        value = (
            ((NAC.scatter_next_subtract_from - (next_value & NAC.scatter_next_mask)) | NAC.scatter_next_or) + index
        ) & WORDS.byte_mask
    return count, scattered


def build_scatter_vectors(body: bytes, *, table: Sequence[int], masks: int) -> tuple[int, bytes, bytes]:
    """Two vectors as long as it, each of its bytes put through two tables."""
    count, scattered = scatter_mutated(body, table=table, masks=masks)
    signature = load_nac_tables().signature
    first_table = read_table(signature, at=NAC.scatter_vector_first_table_at)
    second_table = read_table(signature, at=NAC.scatter_vector_second_table_at)
    through = read_table(signature, at=NAC.permutation_tables[1])
    outer = read_table(signature, at=NAC.scatter_vector_outer_table_at)
    first = bytearray(count)
    second = bytearray(count)
    for index in range(count):
        entry = scattered[index]
        first[index] = first_table[entry] ^ second_table[entry]
        prefix = ((~(index >> 1)) & NAC.scatter_prefix_mask) + (index >> 2) + NAC.scatter_prefix_add
        second[index] = (
            (prefix & WORDS.byte_mask) ^ through[outer[entry] ^ NAC.key_table_xor] ^ NAC.scatter_byte_xor
        ) & WORDS.byte_mask
    return count, bytes(first), bytes(second)


def build_round_tables(state: bytearray) -> None:
    """Sixteen tables of 128 words, each seeded from four bytes of the state, written over the state's middle."""
    signature = load_nac_tables().signature
    blocks = signature[NAC.block_tables_at : NAC.block_tables_at + NAC.block_tables_bytes]
    permutation = [
        read_word(state, at=NAC.permutation_second_at + WORDS.word_bytes * index) for index in range(NAC.table_entries)
    ]
    for table in range(NAC.round_table_count):
        lane = (NAC.cipher_lanes * (table & 3)) | (table >> 2)
        first_byte = state[NAC.round_seed_first_at + lane]
        seed = (
            (
                (first_byte ^ state[NAC.round_seed_second_at + lane])
                + (first_byte ^ state[NAC.key_bytes_low_source_at + lane])
            )
            & WORDS.byte_mask
        ) ^ NAC.round_seed_xor
        counter = NAC.round_counter_start
        base = NAC.round_tables_at + NAC.round_table_span * (table & 3) + NAC.round_table_stride * (table >> 2)
        table_base = NAC.round_table_lane_bytes * (table & 3) + NAC.round_table_row_bytes * (table >> 2)
        for index in range(NAC.round_table_entries):
            first = permutation[blocks[table_base + 2 * index] ^ seed]
            second = permutation[blocks[table_base + 2 * index + 1] ^ seed]
            write_word(
                state,
                at=base + 2 * WORDS.word_bytes * index,
                value=((counter + NAC.round_counter_addend) & WORDS.word_mask) ^ first ^ NAC.round_word_xor,
            )
            write_word(
                state,
                at=base + 2 * WORDS.word_bytes * index + WORDS.word_bytes,
                value=counter ^ second ^ NAC.round_word_xor,
            )
            counter = (counter + NAC.round_counter_step) & WORDS.word_mask


def build_region(state: bytes | bytearray) -> bytes:
    """The sixteen bytes every run starts from, four words of the state each picking four bytes of a table, mixed with
    the differences."""
    selectors = load_nac_tables().signature[
        NAC.region_selectors_at : NAC.region_selectors_at + NAC.region_selectors_bytes
    ]
    out = bytearray(NAC.block_bytes)
    for index in range(NAC.cipher_lanes):
        value = read_word(state, at=NAC.region_words_at + WORDS.word_bytes * index)
        for byte, (base, modulus) in enumerate(NAC.region_selector_places):
            out[NAC.cipher_lanes * index + byte] = selectors[base + value % modulus]
    for index in range(NAC.block_bytes):
        out[index] ^= state[NAC.differences_at + index]
    return bytes(out)


def build_buffers(key_bytes: bytes, *, first_vector: bytes) -> tuple[bytes, ...]:
    """Sixteen buffers as long as the scatter, each the first vector under one of sixteen tables, seeded from two bytes
    of the key."""
    blocks = load_nac_tables().signature[NAC.block_tables_at : NAC.block_tables_at + NAC.block_tables_bytes]
    out = [b""] * NAC.buffer_count
    for iteration in range(NAC.buffer_count):
        quarter = iteration >> 2
        remainder = iteration & 3
        place = NAC.buffer_place_stride * quarter + NAC.cipher_lanes * remainder
        mixed_place = (
            (place & NAC.buffer_place_mask)
            + ((NAC.buffer_pre_subtract_from - 2 * place) & NAC.buffer_pre_mask)
            + NAC.buffer_pre_add
        )
        first_index = mixed_place ^ NAC.buffer_first_index_xor
        second_index = NAC.buffer_second_index_at + (
            (mixed_place & NAC.buffer_second_index_mask) ^ NAC.buffer_second_index_xor
        )
        seed = (
            (
                (key_bytes[first_index] ^ key_bytes[second_index])
                - (key_bytes[second_index] ^ key_bytes[second_index - NAC.buffer_second_index_at])
            )
            & WORDS.byte_mask
        ) ^ NAC.buffer_seed_xor
        table_offset = NAC.buffer_table_at + (place & NAC.buffer_place_mask) * NAC.table_entries
        out[quarter + NAC.cipher_lanes * remainder] = bytes(
            (
                (((index ^ NAC.buffer_index_xor) + NAC.buffer_index_add) & WORDS.byte_mask)
                ^ blocks[table_offset + (value ^ seed)]
                ^ NAC.buffer_output_xor
            )
            & WORDS.byte_mask
            for index, value in enumerate(first_vector)
        )
    return tuple(out)


def read_row_value(column: int, *, row: int, state: bytes | bytearray, buffer: bytes) -> int:
    """One of the two halves of the state picked by two of its words, one byte of `buffer` under it."""
    value = read_word(state, at=NAC.permutation_first_at + WORDS.word_bytes * column) ^ read_word(
        state, at=NAC.first_word_rows.words_at + WORDS.word_bytes * row
    )
    masks = read_word(state, at=NAC.masks_at)
    index = value & ~masks & WORDS.word_mask
    if index >= len(buffer):
        index %= len(buffer)
    return (
        ((((index & WORDS.byte_mask) ^ NAC.row_value_index_xor) + NAC.row_value_index_add) & WORDS.byte_mask)
        ^ buffer[index]
        ^ NAC.row_value_output_xor
    )


def build_first_record(chain: Sequence[int]) -> bytes:
    """The seventeen bytes each run's record starts with."""
    return bytes(
        (
            (chain[(NAC.first_record_chain_start + NAC.first_record_chain_stride * index) % NAC.random_bytes] + index)
            & WORDS.byte_mask
        )
        ^ NAC.first_record_xor
        for index in range(NAC.record_bytes)
    )


def mix_state(state: bytes | bytearray, *, base: int, rows: Sequence[int], first: int, second: int) -> tuple[int, ...]:
    """The seventeen bytes a round is computed from, each two bytes of the key added and a row XORed in, in the order
    `NAC.mix_rows` lists them, with one the two feedback words folded with two key bytes."""
    at = NAC.key_bytes_at + base
    first_key, second_key = NAC.mix_feedback_key_bytes
    folded = second ^ first ^ (state[at + first_key] + state[at + second_key])
    mixed = []
    for place, (first_offset, second_offset, row, xored) in enumerate(NAC.mix_rows):
        if place == NAC.mix_feedback_row:
            mixed.append(folded & WORDS.byte_mask)
        value = state[at + first_offset] + state[at + second_offset]
        value ^= rows[row]
        if xored:
            value ^= NAC.feedback_xor
        mixed.append(value & WORDS.byte_mask)
    return tuple(mixed)


class TailState:
    """Per-round mutable state carried across one signature run (`rows`, `record`, and `feedback`)."""

    def __init__(self, *, rows: Sequence[int], first_record: bytes, feedback: int, constants: Sequence[int]) -> None:
        self.rows = list(rows)
        self.record = [*first_record] + [0] * (NAC.record_length - NAC.record_bytes)
        self.feedback = feedback
        self.constants = tuple(constants)

    def start_feedback(self, *, first: int, second: int) -> None:
        """The first round's feedback into rows seven and three."""
        value = first ^ second ^ self.rows[1]
        self.rows[7] = value
        self.rows[3] ^= value ^ NAC.feedback_xor


def mix_round_tables(
    mixed: Sequence[int], *, tables: NACTables, round_index: int, state: bytes | bytearray
) -> tuple[int, int, int, int]:
    """The seventeen mixed bytes through this round's eight tables, each word summed from its lookups and its folded
    ones, then XORed with one of the round's four selector words."""

    def summed(lookups: Sequence[tuple[int, int]]) -> int:
        return reduce(
            xor,
            (
                tables.signature_word(
                    NAC.signature_tables[round_index * NAC.signature_table_slots + slot], index=mixed[byte]
                )
                for slot, byte in lookups
            ),
            0,
        )

    selectors = NAC.selectors_at + NAC.round_selector_stride * (NAC.signature_rounds - 1 - round_index)
    words = [
        summed(lookups) ^ summed(folds) ^ read_word(state, at=selectors + WORDS.word_bytes * place)
        for place, (lookups, folds) in enumerate(zip(NAC.round_word_lookups, NAC.round_word_folds, strict=True))
    ]
    return words[0], words[1], words[2], words[3]


def expand_record(words: tuple[int, int, int, int], *, difference: int) -> list[int]:
    """The seventeen bytes a round writes its record and rows from, taken byte by byte out of its four words, with the
    difference as the ninth byte and XORed into the first."""
    expected = []
    for place, source in enumerate(NAC.record_layout):
        if place == NAC.record_fixed_index:
            expected.append(difference)
            continue
        word, byte = source
        value = (words[word] >> (BITS_PER_BYTE * byte)) & WORDS.byte_mask
        if place == NAC.record_difference_xor_at:
            value ^= difference
        expected.append(value)
    return expected


def feed_back_blocks(tail: TailState, *, expected: Sequence[int], difference: int, round_index: int) -> None:
    """The record written for the next round, sixteen rows set from the block tables through the expected bytes (the
    ninth one left alone), and rows seven and three fed back."""
    tables = load_nac_tables()
    tail.record[NAC.record_bytes * (round_index + 1) : NAC.record_bytes * (round_index + 2)] = list(expected)
    blocks = tables.signature[NAC.block_tables_at : NAC.block_tables_at + NAC.block_tables_bytes]
    for index in range(NAC.record_bytes):
        if index == NAC.record_fixed_index:
            continue
        pointer = (
            NAC.block_tables[
                NAC.block_tables_per_round * round_index + tables.signature_long(NAC.block_pointers_at, index=index)
            ]
            - NAC.block_tables_base
        )
        value = blocks[pointer + (expected[index] ^ (difference if index == 0 else 0))]
        mode = tables.signature_long(NAC.block_modes_at, index=index)
        if mode == NAC.feedback_row:
            value ^= NAC.feedback_xor
        tail.rows[mode] = value
    first_row, second_row, third_row = NAC.feedback_row_positions
    second = tail.rows[first_row] ^ tail.rows[second_row] ^ tail.feedback ^ tail.rows[third_row] ^ NAC.feedback_add
    tail.rows[7] = second
    tail.rows[3] ^= second


def last_round_answer(tail: TailState, *, expected: Sequence[int]) -> int:
    """The one byte the staging starts from, from four bytes of the expected record and the four constants the run
    started with."""
    first, second, third, fourth = tail.constants
    first_at, second_at, third_at, fourth_at = NAC.last_answer_positions
    value = expected[first_at] ^ NAC.last_answer_xor
    value = (value - first + fourth) & WORDS.byte_mask
    value ^= expected[second_at]
    value = (value + third - expected[third_at]) & WORDS.byte_mask
    value ^= second
    return (value + expected[fourth_at]) & WORDS.byte_mask


def run_cipher_round(tail: TailState, *, state: bytes | bytearray, round_index: int) -> int:
    """One of the nine rounds. It answers a byte only the last round produces."""
    tables = load_nac_tables()
    base = tables.signature_long(0, index=round_index)
    rows = tail.rows
    mixed = mix_state(state, base=base, rows=rows, first=rows[3], second=rows[7])
    words = mix_round_tables(mixed, tables=tables, round_index=round_index, state=state)
    expansion = NAC.expansion_rounds[round_index]
    first_at, second_at = NAC.record_difference_positions
    difference = (
        tail.feedback
        ^ tail.record[NAC.record_bytes * expansion + first_at]
        ^ tail.record[NAC.record_bytes * expansion + second_at]
        ^ mixed[1]
        ^ ((words[1] >> (BITS_PER_BYTE * 2)) & WORDS.byte_mask)
        ^ NAC.difference_xor
    )
    expected = expand_record(words, difference=difference)
    tail.rows[NAC.run_rows_start : NAC.run_rows_start + NAC.run_rows_bytes] = expected[: NAC.run_rows_bytes]
    if round_index < NAC.rounds_with_blocks:
        feed_back_blocks(tail, expected=expected, difference=difference, round_index=round_index)
        answer = 0
    else:
        answer = last_round_answer(tail, expected=expected)
    tail.record[: NAC.record_bytes] = expected
    return answer


def read_staging_words(state: bytes | bytearray, *, index: int, selector: int, permutation: int) -> tuple[int, int]:
    """Which two of the round tables each place of the state reads, the eleventh place differently from the others."""
    offset = NAC.staging_table_bytes * (index & 3) | selector
    second_tables = NAC.staging_second_tables_at
    third_tables = NAC.staging_third_tables_at
    fourth_tables = NAC.staging_fourth_tables_at
    match index:
        case 0 | 1 | 2 | 3:
            left, right = read_word(state, at=NAC.round_tables_at + WORDS.word_bytes * offset), permutation
        case 4 | 5:
            left, right = read_word(state, at=second_tables + WORDS.word_bytes * offset), permutation
        case 6 | 7:
            left, right = permutation, read_word(state, at=second_tables + WORDS.word_bytes * offset)
        case 8 | 9:
            left, right = read_word(state, at=third_tables + WORDS.word_bytes * offset), permutation
        case NAC.staged_special_index:
            left = read_word(state, at=NAC.permutation_second_at + WORDS.word_bytes * selector)
            right = read_word(state, at=NAC.permutation_second_at)
        case NAC.staging_last_table_place:
            left, right = permutation, read_word(state, at=third_tables + WORDS.word_bytes * offset)
        case _:
            left, right = read_word(state, at=fourth_tables + WORDS.word_bytes * offset), permutation
    return left, right


def staged_special_value(
    state: bytes | bytearray,
    *,
    selector: int,
    through: int,
    left: int,
    right: int,
    counter: int,
    masks: int,
    last: int,
) -> int:
    """Special-case staging lookup for slot 11, which mixes five additional soup words."""
    tables = load_nac_tables()
    low = (
        state[NAC.staged_special_byte_at]
        ^ state[NAC.record_at + tables.signature_long(NAC.staging_selector_at, index=NAC.staged_special_index)]
        ^ last
    ) & WORDS.byte_mask
    other = read_word(state, at=NAC.staging_special_tables_at + WORDS.word_bytes * selector)
    spread = (
        read_word(state, at=NAC.permutation_second_at + WORDS.word_bytes * low)
        ^ other
        ^ read_word(state, at=NAC.permutation_second_at + WORDS.word_bytes * (last & WORDS.byte_mask))
        ^ counter
        ^ NAC.staged_special_spread_xor
    )
    further = read_word(state, at=NAC.permutation_second_at + WORDS.word_bytes * state[NAC.staged_special_further_at])
    through_xor = NAC.staging_through_xor
    value = left ^ right ^ through ^ (masks & left) ^ (masks & right) ^ (masks & through) ^ (through_xor & masks)
    value ^= further ^ spread
    return value ^ (((spread ^ further) ^ through_xor) & masks)


def build_staging(state: bytes | bytearray, *, second_vector: bytes, count: int, last: int) -> bytes:
    """Sixteen bytes the last round's answer and five more tables of the state pick from the scatter's second vector."""
    tables = load_nac_tables()
    masks = read_word(state, at=NAC.masks_at)
    staging = bytearray(NAC.block_bytes)
    for index in range(NAC.block_bytes):
        table_row = tables.signature_long(NAC.staging_table_row_at, index=index) >> 2
        selector = state[NAC.record_at + tables.signature_long(NAC.staging_selector_at, index=index)]
        if index == NAC.staged_special_index:
            selector ^= state[NAC.staged_special_byte_at]
        permutation = read_word(state, at=NAC.permutation_second_at + WORDS.word_bytes * state[NAC.region_at + index])
        left, right = read_staging_words(state, index=index, selector=selector, permutation=permutation)
        through = read_word(state, at=NAC.second_word_rows.words_at + WORDS.word_bytes * table_row)
        counter = (selector * NAC.staging_counter_multiplier + NAC.staging_counter_addend) & WORDS.word_mask
        left_masked = masks & left
        through_masked = masks & (through ^ NAC.staging_through_xor)
        right_masked = masks & right
        if index == NAC.staged_special_index:
            value = staged_special_value(
                state,
                selector=selector,
                through=through,
                left=left,
                right=right,
                counter=counter,
                masks=masks,
                last=last,
            )
        else:
            outer = masks & (counter ^ NAC.staging_outer_xor)
            left ^= outer
            right ^= counter ^ (through ^ NAC.staging_through_xor) ^ left
            value = (left_masked ^ through_masked ^ right ^ right_masked) ^ NAC.staging_outer_xor
        value %= count
        staging[index] = ((value >> 2) ^ second_vector[value] ^ NAC.staging_byte_xor) & WORDS.byte_mask
    return bytes(staging)


def build_final(staging: bytes, *, state: bytes | bytearray) -> bytes:
    """The run's sixteen bytes, each the staged byte folded with a byte a table names, less a byte of the program's
    table."""
    tables = load_nac_tables()
    out = bytearray(NAC.block_bytes)
    for index in range(NAC.block_bytes):
        selector = state[NAC.p_table_selectors_at + index]
        named = tables.signature_long(NAC.final_named_at, index=selector)
        staged = staging[index]
        if staged == 0:
            value = named & WORDS.byte_mask
        elif named == staged:
            value = 0
        else:
            value = combine_key_bytes(staged, second_index=named)
        out[index] = (
            (value - state[NAC.p_table_at + NAC.staging_table_bytes * selector + staged]) + NAC.final_add
        ) & WORDS.byte_mask ^ NAC.final_xor
    return bytes(out)


def combine_lane(kind: int, *, left: int, right: int) -> int:
    """The five 8-bit operations the program's vector instructions choose from."""
    match kind:
        case 0:
            return left & right
        case 1:
            return left | right
        case 2:
            return left ^ right
        case 3:
            return (left + right) & WORDS.byte_mask
        case _:
            return (left - right) & WORDS.byte_mask


class SignatureProgram:
    """The signer's little program run over the state with six registers and sixteen 16-byte vectors, writing the table
    `build_final` reads."""

    instruction_words: int = 3
    spread_instruction_words: int = 4
    jump_words: int = 2

    def __init__(self, *, state: bytes | bytearray) -> None:
        tables = load_nac_tables()
        self.state = state
        self.program = tables.program_words()
        self.constants = tables.constants
        self.output = bytearray(NAC.p_table_bytes)
        self.registers = [0] * NAC.program_register_count
        self.vectors = [[0] * NAC.block_bytes for _ in range(NAC.block_bytes)]

    def run(self) -> bytes:
        position = 0
        while position < len(self.program):
            operation, first, second = self.program[position : position + self.instruction_words]
            position = self.step(operation, first=first, second=second, position=position)
        return bytes(self.output)

    def step(self, operation: int, *, first: int, second: int, position: int) -> int:
        """One instruction: where the next one is."""
        if operation < SignatureOpcode.LOAD_LOW_BYTE:
            return self.run_register_operation(operation, first=first, second=second, position=position)
        if operation <= SignatureOpcode.LOAD_CONSTANTS:
            return self.load_vector(operation, first=first, second=second, position=position)
        if operation < SignatureOpcode.STORE:
            return self.combine_vectors(operation, first=first, second=second, position=position)
        return self.store_or_jump(operation, first=first, second=second, position=position)

    def read_register(self, register: int) -> int:
        """The low byte of a register numbered eight and up, the whole of one below."""
        index = register % NAC.program_register_bytes
        if register & NAC.program_register_bytes:
            return self.registers[index] & WORDS.byte_mask
        return self.registers[index]

    def write_register(self, register: int, *, value: int) -> None:
        """Into the low byte of a register numbered eight and up, the whole of one below."""
        index = register % NAC.program_register_bytes
        if register & NAC.program_register_bytes:
            self.registers[index] = (self.registers[index] & ~WORDS.byte_mask) | (value & WORDS.byte_mask)
        else:
            self.registers[index] = value

    def run_register_operation(self, operation: int, *, first: int, second: int, position: int) -> int:
        match operation:
            case SignatureOpcode.LOAD_STATE:
                self.write_register(second, value=self.state[first])
            case SignatureOpcode.COPY_REGISTER:
                self.write_register(second, value=self.read_register(first))
            case SignatureOpcode.XOR_IMMEDIATE:
                self.write_register(second, value=self.read_register(second) ^ first)
            case SignatureOpcode.XOR_STATE:
                self.write_register(second, value=self.read_register(second) ^ self.state[first])
            case SignatureOpcode.XOR_REGISTER:
                value = 0 if first == second else self.read_register(second) ^ self.read_register(first)
                self.write_register(second, value=value)
            case SignatureOpcode.ADD_IMMEDIATE:
                self.write_register(second, value=self.read_register(second) + first)
            case SignatureOpcode.AND_IMMEDIATE:
                self.write_register(second, value=self.read_register(second) & first)
        return position + self.instruction_words

    def spread_pairs(self, source: int, *, destination: int, selector: int) -> None:
        """Each four-byte word of the destination gets two bytes of one pair of the source, the rest of it as it was."""
        value = list(self.vectors[source])
        for index in range(NAC.cipher_lanes):
            word = (selector >> (2 * index)) & 3
            value[NAC.cipher_lanes * index] = self.vectors[source][2 * word]
            value[NAC.cipher_lanes * index + 1] = self.vectors[source][2 * word + 1]
        self.vectors[destination] = value

    def spread_words(self, source: int, *, destination: int, selector: int) -> None:
        """Each four-byte word of the destination is one word of the source, picked two bits at a time."""
        value = [0] * NAC.block_bytes
        for index in range(NAC.cipher_lanes):
            word = (selector >> (2 * index)) & 3
            value[NAC.cipher_lanes * index : NAC.cipher_lanes * index + NAC.cipher_lanes] = self.vectors[source][
                NAC.cipher_lanes * word : NAC.cipher_lanes * word + NAC.cipher_lanes
            ]
        self.vectors[destination] = value

    def load_vector(self, operation: int, *, first: int, second: int, position: int) -> int:
        """A vector from a register, from another one, or from the constants. The two spreads name their destination in
        a fourth word."""
        match operation:
            case SignatureOpcode.LOAD_LOW_BYTE:
                self.vectors[second] = [0] * NAC.block_bytes
                self.vectors[second][0] = self.read_register(first) & WORDS.byte_mask
            case SignatureOpcode.SPREAD_BYTE:
                for index in range(2 * NAC.cipher_lanes):
                    value = self.vectors[first][index]
                    self.vectors[second][2 * index] = value
                    self.vectors[second][2 * index + 1] = value
            case SignatureOpcode.SPREAD_PAIRS:
                self.spread_pairs(second, destination=self.program[position + self.instruction_words], selector=first)
            case SignatureOpcode.SPREAD_WORDS:
                self.spread_words(second, destination=self.program[position + self.instruction_words], selector=first)
            case SignatureOpcode.COPY_VECTOR:
                self.vectors[second] = list(self.vectors[first])
            case SignatureOpcode.LOAD_CONSTANTS:
                row = NAC.block_bytes * first
                self.vectors[second] = list(self.constants[row : row + NAC.block_bytes])
        spreads = (SignatureOpcode.SPREAD_PAIRS, SignatureOpcode.SPREAD_WORDS)
        return position + (self.spread_instruction_words if operation in spreads else self.instruction_words)

    def combine_vectors(self, operation: int, *, first: int, second: int, position: int) -> int:
        """Each byte of one vector with the byte beside it in another vector, or in a row of the constants."""
        if operation < SignatureOpcode.LANE_WITH_CONSTANTS:
            other = self.vectors[first]
            kind = operation - SignatureOpcode.LANE_WITH_VECTOR
        else:
            row = NAC.block_bytes * first
            other = self.constants[row : row + NAC.block_bytes]
            kind = operation - SignatureOpcode.LANE_WITH_CONSTANTS
        self.vectors[second] = [
            combine_lane(kind, left=byte, right=other[index]) for index, byte in enumerate(self.vectors[second])
        ]
        return position + self.instruction_words

    def store_or_jump(self, operation: int, *, first: int, second: int, position: int) -> int:
        """A vector stored into the table, at a word or at a register's offset, and the jump, which is two words long
        when it is not taken."""
        match operation:
            case SignatureOpcode.STORE:
                for index in range(NAC.block_bytes):
                    self.output[first + index] = self.vectors[second][index] & WORDS.byte_mask
            case SignatureOpcode.STORE_AT_REGISTER:
                offset = first + self.registers[NAC.program_loop_register]
                if NAC.p_table_at <= offset < NAC.region_at:
                    for index in range(NAC.block_bytes):
                        self.output[offset - NAC.p_table_at + index] = self.vectors[second][index] & WORDS.byte_mask
            case SignatureOpcode.JUMP:
                if self.registers[NAC.program_loop_register] != NAC.program_loop_end:
                    return first
                return position + self.jump_words
            case _:
                raise ProtocolError(
                    f"the signature's program holds operation {operation} at word {position}, not one of its"
                    f" {SignatureOpcode.OPERATION_COUNT}"
                )
        return position + self.instruction_words


class SignatureState(BaseModel, frozen=True):
    """What `build_signature_state` hands the runs: the state after the program ran, the sixteen buffers, the scatter's
    second vector, and how long the scatter is."""

    state: bytes = Field(repr=False)
    buffers: tuple[bytes, ...] = Field(repr=False)
    second_vector: bytes = Field(repr=False)
    count: int


def write_p_table_selectors(*, body: bytes, state: bytearray) -> None:
    """The sixteen bytes that say which of the program's tables `build_final` reads."""
    first_row, second_row = NAC.p_table_selector_positions
    for index in range(NAC.p_table_selector_pairs):
        value = body[first_row + index] ^ body[second_row + index]
        divisor = NAC.p_table_selector_divisor
        state[NAC.p_table_selectors_at + 2 * index] = value % divisor
        state[NAC.p_table_selectors_at + 2 * index + 1] = value // divisor % divisor


def build_signature_state(body: bytes, *, random: bytes, blob: bytes) -> SignatureState:
    """Everything one signature shares across its runs, from the body, the random bytes and the blob."""
    if len(blob) > NAC.blob_maximum_bytes:
        raise ProtocolError(f"a blob of {len(blob)} bytes exceeds the {NAC.blob_maximum_bytes} the signer stages")
    state = bytearray(NAC.state_bytes)
    table = build_value_table(body)
    first, second = build_permutations(table)
    for index in range(NAC.table_entries):
        write_word(state, at=NAC.permutation_second_at + WORDS.word_bytes * index, value=second[index])
        write_word(state, at=NAC.permutation_first_at + WORDS.word_bytes * index, value=first[index])
    count, _ = scatter_body(body)
    if count == 0:
        raise ProtocolError("the body scatters to no slot, and every index after that is taken modulo it")
    # Mirrors the native layout; nothing reads it.
    state[NAC.scattered_count_at : NAC.scattered_count_at + NAC.long_bytes] = count.to_bytes(NAC.long_bytes, "little")
    first_at, second_at = NAC.key_map_cursor_positions
    key_map = build_key_map(build_divisor(body), cursor=body[first_at] ^ body[second_at])
    state[NAC.key_map_at : NAC.key_map_at + NAC.key_map_bytes] = key_map
    key_bytes = build_key_bytes(body, key_map=key_map)
    state[NAC.key_bytes_at : NAC.key_bytes_at + NAC.signature_key_bytes] = key_bytes
    chain = build_chain(body)
    masks = build_chain_masks(chain)
    flags = chain[NAC.chain_length - 1] & WORDS.word_mask
    run_phase(body, key_map=key_map, table=table, flags=flags, state=state)
    count, first_vector, second_vector = build_scatter_vectors(body, table=table, masks=masks)
    build_round_tables(state)
    state[NAC.region_at : NAC.region_at + NAC.block_bytes] = build_region(state)
    write_p_table_selectors(body=body, state=state)
    write_word(state, at=NAC.masks_at, value=masks)
    write_word(state, at=NAC.flags_at, value=flags)
    state[NAC.p_table_at : NAC.p_table_at + NAC.p_table_bytes] = SignatureProgram(state=state).run()
    state[NAC.random_at : NAC.random_at + NAC.random_bytes] = random
    state[NAC.blob_at : NAC.blob_at + len(blob)] = blob
    key = bytes(state[NAC.key_bytes_at : NAC.key_bytes_at + NAC.signature_key_bytes])
    buffers = build_buffers(key, first_vector=first_vector)
    return SignatureState(state=bytes(state), buffers=buffers, second_vector=second_vector, count=count)


def start_rows(
    state: bytes | bytearray, *, buffers: Sequence[bytes], chain: Sequence[int]
) -> tuple[list[int], bytes, int]:
    """The thirty-two rows a run starts with, its first record, and the feedback byte."""
    rows = [0] * NAC.row_count
    for index, row in enumerate(NAC.chain_rows):
        rows[row[2]] = read_row_value(chain[row[0]], row=row[1], state=state, buffer=buffers[index + 4])
    for row in NAC.single_rows:
        rows[row[0]] = read_row_value(chain[row[1]], row=row[2], state=state, buffer=buffers[row[3]])
    first_record = build_first_record(chain)
    first_at, second_at, third_at = NAC.start_difference_positions
    differences = state[NAC.differences_at : NAC.differences_at + NAC.record_bytes]
    first = ((chain[0] ^ NAC.start_first_xor) + differences[first_at] - differences[0]) & WORDS.byte_mask
    first ^= chain[1]
    second = (chain[2] - differences[second_at]) & WORDS.byte_mask
    second = (second + first) & WORDS.byte_mask
    second ^= differences[third_at]
    second = (second - chain[3]) & WORDS.byte_mask
    return rows, first_record, second ^ NAC.feedback_byte_xor


def mix_final_state(
    state: bytes | bytearray, *, chain: Sequence[int], first: int, second: int, third: int
) -> tuple[int, int]:
    """The two feedback bytes rounds three and seven are given, from the region and four of the chain."""
    low_at, first_at, high_at, high_xor_at, other_first_at, other_second_at, answer_first_at, answer_xor_at = (
        NAC.final_mix_region_positions
    )
    region = state[NAC.region_at : NAC.region_at + NAC.block_bytes]
    low = ((chain[8] ^ 5) + ~region[low_at] + region[first_at]) & WORDS.byte_mask
    carry = ((-((low * 2 + 2) & WORDS.byte_mask)) & NAC.final_mix_carry_mask) + low + NAC.final_mix_carry_add
    carry = (carry ^ chain[9] ^ NAC.final_mix_carry_xor) & WORDS.byte_mask
    high = (first - region[high_at]) & WORDS.byte_mask
    high = (high + carry) & WORDS.byte_mask
    high ^= region[high_xor_at]
    high = (
        high + (chain[NAC.final_mix_high_chain_at] ^ NAC.final_mix_high_xor) + NAC.final_mix_high_add
    ) & WORDS.byte_mask
    other = ((third ^ NAC.final_mix_other_xor) - region[other_first_at] + region[other_second_at]) & WORDS.byte_mask
    other ^= chain[5]
    answer = (chain[6] + NAC.final_mix_answer_subtract_from - region[answer_first_at]) & WORDS.byte_mask
    answer = (answer + other) & WORDS.byte_mask
    answer ^= region[answer_xor_at]
    answer = (answer + NAC.final_mix_answer_subtract_from - second) & WORDS.byte_mask
    return answer, high


def run_signature_rounds(tail: TailState, *, state: bytes | bytearray, chain: Sequence[int]) -> int:
    """The feedback bytes of `soup` go in after rounds three and seven, and the last round's byte is the answer."""
    first_at, second_at, third_at = NAC.final_mix_chain_positions
    first, second = mix_final_state(
        state, chain=chain, first=chain[first_at], second=chain[second_at], third=chain[third_at]
    )
    last = 0
    for round_index in range(NAC.signature_rounds):
        value = run_cipher_round(tail, state=state, round_index=round_index)
        if round_index == NAC.first_feedback_round:
            tail.feedback = first ^ NAC.feedback_byte_xor
        elif round_index == NAC.second_feedback_round:
            tail.feedback = second ^ NAC.feedback_byte_xor
        elif round_index == NAC.last_round:
            last = value
    return last


def write_run_back(tail: TailState, *, rows: Sequence[int], state: bytearray) -> None:
    """The rows it started with, its record and its feedback written into the state for the staging."""
    for index in range(NAC.row_count):
        state[NAC.rows_at + index] = rows[index] & WORDS.byte_mask
    for index in range(NAC.record_length):
        state[NAC.record_at + index] = tail.record[index] & WORDS.byte_mask
    state[NAC.row_feedback_at] = tail.feedback & WORDS.byte_mask


def sign_validation_body(body: bytes, *, random: bytes, blob: bytes) -> bytes:
    """The sixteen-byte signature over one validation body, from sixteen random bytes and the blob the stamp is built
    around. There is one run per sixteen bytes of the blob, and each folds the last result into its chain."""
    if len(body) != NAC.validation_body_bytes:
        raise ProtocolError(f"a validation body is {len(body)} bytes, not {NAC.validation_body_bytes}")
    if not blob:
        raise ProtocolError("the blob to sign is empty")
    if len(blob) % NAC.blob_alignment:
        raise ProtocolError(f"a blob of {len(blob)} bytes is not a multiple of {NAC.blob_alignment}")
    work = build_signature_state(body, random=random, blob=blob)
    state = bytearray(work.state)
    chain = [fold_step(random[index], value=blob[index]) for index in range(NAC.random_bytes)]
    result = bytes(NAC.signature_bytes)
    runs = len(blob) // NAC.blob_alignment
    for run in range(runs):
        rows, first_record, feedback = start_rows(state, buffers=work.buffers, chain=chain)
        constants = tuple(state[NAC.region_at + at] for at in NAC.run_constants_positions)
        tail = TailState(rows=rows, first_record=first_record, feedback=feedback, constants=constants)
        first_row, second_row = NAC.run_feedback_rows
        tail.start_feedback(first=rows[first_row], second=rows[second_row])
        last = run_signature_rounds(tail, state=state, chain=chain)
        write_run_back(tail, rows=rows, state=state)
        staging = build_staging(state, second_vector=work.second_vector, count=work.count, last=last)
        result = build_final(staging, state=state)
        if run + 1 < runs:
            chain = [
                fold_step(result[index], value=blob[NAC.blob_alignment * (run + 1) + index])
                for index in range(NAC.random_bytes)
            ]
    return result


def merge_step(first: bytes, *, second: bytes) -> bytes:
    """Sixty-four bytes of `second` put through four tables with the first sixteen of the request's tables, over
    `first`."""
    request = load_nac_tables().request
    first_at, second_at, third_at, fourth_at = NAC.merge_tables
    first_table = read_table(request, at=first_at)
    second_table = read_table(request, at=second_at)
    third_table = read_table(request, at=third_at)
    fourth_table = read_table(request, at=fourth_at)
    constants = NAC.merge_constants
    state_bytes = NAC.merge_state_bytes
    lanes = NAC.cipher_lanes
    state = bytearray(second[: NAC.scramble_half_bytes] + request[: NAC.merge_prefix_bytes])
    for index in range(state_bytes):
        state[index] = (fourth_table[(state[index] + index) & WORDS.byte_mask] + index) & WORDS.byte_mask
    for round_index in range(lanes):
        value = (
            second_table[state[NAC.merge_round_first_at]]
            + first_table[state[NAC.merge_round_second_at]]
            + NAC.merge_round_addend * round_index
        ) & WORDS.byte_mask
        state[0] ^= value
        for index in range(lanes):
            value = (
                second_table[state[NAC.merge_state_first_at + index]]
                + first_table[state[NAC.merge_state_second_at + index]]
                + constants[lanes * round_index + index]
            ) & WORDS.byte_mask
            state[1 + index] ^= value
        for index in range(lanes + 1, state_bytes):
            previous = (index + state_bytes - NAC.merge_lookback) % state_bytes
            value = (
                first_table[state[index - (lanes + 1)]]
                + second_table[state[previous]]
                + index
                + NAC.merge_round_addend * round_index
            ) & WORDS.byte_mask
            state[index] ^= value
    for index in range(state_bytes):
        state[index] = (third_table[state[index]] + index) & WORDS.byte_mask
    return bytes(state[index] ^ first[index] for index in range(NAC.scramble_half_bytes))


def scramble_group(buffer: bytes, *, first_at: int, second_at: int) -> bytes:
    """Two 64-byte halves of `buffer` folded together seven times into a 128-byte group."""
    chain = [
        buffer[first_at : first_at + NAC.scramble_half_bytes],
        buffer[second_at : second_at + NAC.scramble_half_bytes],
    ]
    for _ in range(NAC.scramble_rounds):
        chain.append(merge_step(chain[-2], second=chain[-1]))
    return chain[-2] + chain[-1]


def scramble_body(data: bytes, *, random_padding: bytes) -> bytes:
    """One to 380 bytes of hardware data and the random bytes that complete them to 380, behind the length, whitened
    into the 384-byte scrambled field of a stamp."""
    if not data or len(data) > NAC.hardware_maximum_bytes:
        raise ProtocolError(f"the hardware data is {len(data)} bytes, not between 1 and {NAC.hardware_maximum_bytes}")
    if len(data) + len(random_padding) != NAC.hardware_maximum_bytes:
        raise ProtocolError(
            f"the hardware data and its padding are {len(data)} + {len(random_padding)} bytes, "
            f"not {NAC.hardware_maximum_bytes}"
        )
    buffer = len(data).to_bytes(NAC.scrambled_length_prefix_bytes, "big") + data + random_padding
    return b"".join(
        scramble_group(buffer, first_at=start, second_at=start + NAC.scramble_half_bytes)
        for start in range(0, NAC.scrambled_bytes, NAC.scramble_group_bytes)
    )
