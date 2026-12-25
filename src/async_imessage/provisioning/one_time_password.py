from collections.abc import Iterable, Sequence
from functools import reduce
from operator import xor

from pydantic import BaseModel

from async_imessage.configuration import BITS_PER_BYTE, WORDS
from async_imessage.provisioning.cipher import (
    byte_table,
    constant,
    constant_words,
    load_adi_tables,
    mix_forward,
    mix_word,
    read_words,
    word_table,
)
from async_imessage.provisioning.constants import ADI_CIPHER
from async_imessage.words import byte_of, read_word, rotate_left, rotate_right, swap_bytes, write_word


def expand_schedule(words: Sequence[int]) -> list[int]:
    """A SHA-256-like expansion of sixteen words to sixty-four."""
    expanded = list(words)
    back_two, back_seven, back_fifteen, back_sixteen = ADI_CIPHER.schedule_lookbacks
    for index in range(ADI_CIPHER.schedule_seed_words, ADI_CIPHER.schedule_words):
        recent = expanded[index - back_two]
        first_rotation, second_rotation = ADI_CIPHER.schedule_large_sum_rotations
        large = rotate_right(recent, bits=second_rotation) ^ rotate_right(recent, bits=first_rotation)
        carried = expanded[index - back_seven] ^ (recent >> ADI_CIPHER.schedule_large_sum_shift)
        distant = expanded[index - back_fifteen]
        first_rotation, second_rotation = ADI_CIPHER.schedule_small_sum_rotations
        small = (
            (rotate_right(distant, bits=first_rotation) ^ rotate_right(distant, bits=second_rotation))
            - (distant >> ADI_CIPHER.schedule_small_sum_shift)
        ) & WORDS.word_mask
        expanded.append((expanded[index - back_sixteen] + (large ^ carried ^ small)) & WORDS.word_mask)
    return expanded


def seed_schedule(source: bytes, *, first_word: int | None = None) -> list[int]:
    """Read sixteen 32-bit words from `source` (byte-swapped and XORed), optionally pinning word 0."""
    if first_word is not None:
        return [
            first_word,
            *(
                swap_bytes(read_word(source, at=WORDS.word_bytes * index)) ^ ADI_CIPHER.schedule_seed_xor
                for index in range(1, ADI_CIPHER.schedule_seed_words)
            ),
        ]
    return [
        swap_bytes(read_word(source, at=WORDS.word_bytes * index)) ^ ADI_CIPHER.schedule_seed_xor
        for index in range(ADI_CIPHER.schedule_seed_words)
    ]


class ArxResult(BaseModel, frozen=True):
    """What `arx` ends with: its two outputs, and six of its eight words in their order, the first one
    left out."""

    first_output: int
    second_output: int
    words: tuple[int, ...]


def run_arx(words: Sequence[int], *, mix: Sequence[int], initial: Sequence[int]) -> ArxResult:
    """Sixty-four steps of adds, rotations and XORs over eight words, ending with the last step's two outputs and six of
    the words."""
    first, second, third, fourth, fifth, sixth, seventh, eighth = initial
    first_result = 0
    second_result = 0
    for index in range(ADI_CIPHER.schedule_words):
        rotated = (
            rotate_right(fourth, bits=ADI_CIPHER.arx_shifts[0])
            ^ rotate_right(fourth, bits=ADI_CIPHER.arx_shifts[1])
            ^ rotate_left(fourth, bits=ADI_CIPHER.arx_shifts[2])
        )
        chosen = (((((third ^ second) & fourth) ^ third) - second) * ADI_CIPHER.arx_word_multiplier) & WORDS.word_mask
        seventh_mixed = (
            rotate_left(seventh, bits=ADI_CIPHER.arx_sixth_shifts[0])
            + rotate_right(seventh, bits=ADI_CIPHER.arx_sixth_shifts[1])
            - rotate_right(seventh, bits=ADI_CIPHER.arx_sixth_shifts[2])
        ) & WORDS.word_mask
        partial = chosen ^ rotated
        step_mix = (
            words[index]
            - seventh
            + ADI_CIPHER.arx_word_multiplier * fifth
            + ADI_CIPHER.arx_add
            - mix[index]
            + (seventh ^ sixth)
            - (eighth ^ seventh_mixed)
        ) & WORDS.word_mask
        first_result = (partial + step_mix) & WORDS.word_mask
        second_result = (step_mix + first) & WORDS.word_mask
        if index == ADI_CIPHER.arx_last_step:
            break
        first, second, third, fourth, fifth, sixth, seventh, eighth = (
            second,
            third,
            fourth,
            first_result,
            sixth,
            seventh,
            second_result,
            fifth,
        )
    return ArxResult(
        first_output=first_result, second_output=second_result, words=(second, third, fourth, fifth, sixth, seventh)
    )


def put_context_words(context: bytearray, *, at: int, words: Sequence[int], xors: Sequence[int] | None = None) -> None:
    """Four words into the context, each XORed with a word of the constants when there are any."""
    for lane in range(ADI_CIPHER.lanes):
        value = words[lane] if xors is None else words[lane] ^ xors[lane]
        write_word(context, at=at + WORDS.word_bytes * lane, value=value)


def put_row_words(row: list[int], *, at: int, words: Sequence[int], xors: Sequence[int]) -> None:
    """Four words into a schedule's row, each XORed with a word of the constants."""
    for lane in range(ADI_CIPHER.lanes):
        row[at + lane] = words[lane] ^ xors[lane]


def build_shuffle(two: bytes, *, head: bytes, chain: int) -> bytes:
    """The shuffle the source ends with: eight bytes of its own, the constant `0x1a4740` three times
    over with a mark in the third, a fixed tail, and ninety-five bytes of `two` folded in at the places a division by 55
    picks."""
    shuffle = bytearray(ADI_CIPHER.schedule_seed_bytes)
    shuffle[: len(head)] = head
    for at in range(len(head), ADI_CIPHER.shuffle_mark_at + 1, ADI_CIPHER.constant_bytes):
        shuffle[at : at + ADI_CIPHER.constant_bytes] = constant(ADI_CIPHER.shuffle_fixed_words)
    shuffle[ADI_CIPHER.shuffle_mark_at] = ADI_CIPHER.shuffle_mark
    shuffle[-len(ADI_CIPHER.shuffle_tail) :] = ADI_CIPHER.shuffle_tail
    for round_index in range(ADI_CIPHER.shuffle_rounds):
        base = ADI_CIPHER.shuffle_first_base + ADI_CIPHER.shuffle_per_round * round_index
        first_index = ADI_CIPHER.shuffle_first_index + ADI_CIPHER.shuffle_stride * round_index
        for step in range(ADI_CIPHER.shuffle_per_round):
            place = (base + step) % ADI_CIPHER.shuffle_period
            two_byte = two[(first_index + ADI_CIPHER.arx_word_multiplier * step) % ADI_CIPHER.client_secret_bytes]
            value = (
                (two_byte ^ ADI_CIPHER.chain_byte_xors[0]) + (chain ^ ADI_CIPHER.chain_byte_xors[3])
            ) & WORDS.word_mask
            new_byte = (value & WORDS.byte_mask) ^ shuffle[place]
            shuffle[place] = new_byte
            chain ^= (
                (((value & ~WORDS.byte_mask) | new_byte) ^ ADI_CIPHER.chain_byte_xors[2]) * ADI_CIPHER.chain_multiplier
            ) & WORDS.word_mask
    return bytes(shuffle)


def start_shuffle_chain(two: bytes, *, word: int) -> tuple[int, int]:
    """The chain the shuffle starts with, and its eighth byte, from the second byte of `two` and the fourth
    lane."""
    start = (((two[1] ^ ADI_CIPHER.chain_byte_xors[0]) - ADI_CIPHER.chain_byte_xors[1]) ^ word) & WORDS.word_mask
    chain = (
        (((start ^ ADI_CIPHER.chain_byte_xors[2]) * ADI_CIPHER.chain_multiplier) & WORDS.word_mask)
        ^ ADI_CIPHER.chain_xor
    ) & WORDS.word_mask
    return chain, start & WORDS.byte_mask


def generation_products(generation: int) -> tuple[int, ...]:
    """The four 16-bit lanes of the generation that the shuffle's head is made from."""
    products = tuple(
        ((generation * multiplier) >> shift) & WORDS.word_mask
        for multiplier, shift in zip(ADI_CIPHER.lane_multipliers_high, ADI_CIPHER.generation_shifts, strict=True)
    )
    first = (
        ((((generation - products[0]) & WORDS.word_mask) >> 1) + products[0]) & WORDS.word_mask
    ) >> ADI_CIPHER.generation_low_bits
    return (
        first & WORDS.short_mask,
        products[1] & WORDS.short_mask,
        products[2] & WORDS.short_mask,
        products[3] & WORDS.short_mask,
    )


def build_mac_table(one: bytes, *, context: bytearray) -> None:
    """The 384 bytes at `0x130` of the context. Twenty-five blocks of the metadata go through nine rounds
    of tables each; the results are then scattered by a small program of adds, subtractions and XORs that the tables
    choose."""
    block_bytes = ADI_CIPHER.block_bytes
    buffer = bytearray(ADI_CIPHER.mac_table_bytes)
    chain = list(ADI_CIPHER.mac_table_chain_start)
    for chunk in range(ADI_CIPHER.mac_table_chunks):
        straight, other, chain = build_mac_table_block(one, at=chunk * block_bytes, chain=chain)
        for index in range(2 * ADI_CIPHER.lanes):
            buffer[chunk * block_bytes + index] = (
                straight[2 * ADI_CIPHER.lanes - 1 - index] ^ constant(ADI_CIPHER.mac_table_output_words)[index]
            )
            buffer[chunk * block_bytes + 2 * ADI_CIPHER.lanes + index] = (
                other[2 * ADI_CIPHER.lanes - 1 - index]
                ^ constant(ADI_CIPHER.mac_table_output_words)[2 * ADI_CIPHER.lanes + index]
            )
    scatter_mac_table(context, buffer=buffer)


def build_mac_table_block(one: bytes, *, at: int, chain: Sequence[int]) -> tuple[list[int], list[int], list[int]]:
    """One block of the metadata through the table box: two rows of four bytes, and the chain the next block starts
    from."""
    ingest = tuple(byte_table(address) for address in ADI_CIPHER.mac_table_ingest_tables)
    round_tables = tuple(word_table(address) for address in ADI_CIPHER.mac_table_round_g)
    final_tables = tuple(word_table(address) for address in ADI_CIPHER.mac_table_round_f)
    output = tuple(byte_table(address) for address in ADI_CIPHER.mac_table_output_tables)
    lanes = [
        sum(
            ingest[position][one[at + WORDS.word_bytes * lane_index + position] ^ xors[position]] << shift
            for position, shift in enumerate(ADI_CIPHER.mac_table_ingest_shifts)
        )
        for lane_index, xors in enumerate(ADI_CIPHER.mac_table_lanes)
    ]
    first_lane, second_lane, third_lane, fourth_lane = lanes
    state = [
        fourth_lane ^ ADI_CIPHER.mac_table_first_xor[0],
        first_lane ^ ADI_CIPHER.mac_table_first_xor[1],
        second_lane ^ ADI_CIPHER.mac_table_first_xor[2],
        third_lane ^ ADI_CIPHER.mac_table_first_xor[3],
    ]
    for words_at in ADI_CIPHER.mac_table_round_words:
        round_words = constant_words(words_at)
        mixed = [mix_forward(state, tables=round_tables, lane=lane) for lane in range(ADI_CIPHER.lanes)]
        state = [mixed[lane] ^ round_words[lane] for lane in range(ADI_CIPHER.lanes)]
    final_words = constant_words(ADI_CIPHER.mac_table_final_words)
    values = [mix_forward(state, tables=final_tables, lane=lane) ^ chain[lane] for lane in range(ADI_CIPHER.lanes)]
    mixed = [values[lane] ^ final_words[lane] for lane in range(ADI_CIPHER.lanes)]
    straight = [output[position][byte_of(mixed[0], position=position)] for position in range(ADI_CIPHER.lanes)]
    straight += [output[position][byte_of(mixed[3], position=position)] for position in range(ADI_CIPHER.lanes)]
    other = [output[position][byte_of(mixed[2], position=position)] for position in range(ADI_CIPHER.lanes)]
    other += [output[position][byte_of(mixed[1], position=position)] for position in range(ADI_CIPHER.lanes)]
    return (
        straight,
        other,
        [
            second_lane ^ ADI_CIPHER.mac_table_chain_xor[0],
            third_lane ^ ADI_CIPHER.mac_table_chain_xor[1],
            fourth_lane ^ ADI_CIPHER.mac_table_chain_xor[2],
            first_lane ^ ADI_CIPHER.mac_table_chain_xor[3],
        ],
    )


def scatter_mac_table(context: bytearray, *, buffer: bytes | bytearray) -> None:
    """Scatter after the table box: 192 bytes, each picked out of the buffer by the tables and added to, XORed with or
    subtracted from a running word, which the byte written changes in turn."""
    entries = load_adi_tables().raw(ADI_CIPHER.tables_base, length=ADI_CIPHER.mac_table_scatter_entries_bytes)
    accumulator = sum(buffer[at] for at in ADI_CIPHER.mac_table_scatter_sum_at) & WORDS.word_mask
    for index in range(ADI_CIPHER.mac_table_scatter_bytes):
        value = buffer[read_word(entries, at=ADI_CIPHER.mac_table_scatter_entry_bytes * index)]
        if accumulator & ADI_CIPHER.mac_table_scatter_branch_mask == ADI_CIPHER.mac_table_scatter_branch:
            context[ADI_CIPHER.mac_table_scatter_base + index] = (accumulator ^ value) & WORDS.byte_mask
            accumulator = (value + ADI_CIPHER.mac_table_scatter_step) & WORDS.word_mask
            continue
        branch = accumulator & ADI_CIPHER.mac_table_scatter_case_mask
        if branch == ADI_CIPHER.mac_table_scatter_case_subtract:
            mixed = (value - accumulator) & WORDS.word_mask
        elif branch == ADI_CIPHER.mac_table_scatter_case_low_byte:
            mixed = (accumulator & ~WORDS.byte_mask) | ((accumulator + value) & WORDS.byte_mask)
        else:
            mixed = value
        context[ADI_CIPHER.mac_table_scatter_base + index] = mixed & WORDS.byte_mask
        accumulator = ((accumulator ^ mixed) + ADI_CIPHER.mac_table_scatter_step) & WORDS.word_mask


def build_mac_source(context: bytearray, *, two: bytes, generation: int) -> None:
    """The words the context holds from `0x2c0`, out of the client secret through four runs of `arx`, and
    the generation's own arithmetic, which picks eight bytes of a shuffle."""
    mix = word_table(ADI_CIPHER.mac_source_mix_table)
    first = run_mac_first_source(two, mix=mix)
    put_context_words(
        context,
        at=ADI_CIPHER.mac_source_first_at,
        words=first[:4],
        xors=constant_words(ADI_CIPHER.mac_source_first_words),
    )
    put_context_words(
        context,
        at=ADI_CIPHER.mac_source_first_second_at,
        words=first[4:],
        xors=constant_words(ADI_CIPHER.mac_source_first_second_words),
    )
    folded = fold_mac_source(first, mix=mix)
    put_context_words(context, at=ADI_CIPHER.mac_source_folded_at, words=folded[:4])
    put_context_words(context, at=ADI_CIPHER.mac_source_folded_second_at, words=folded[4:])
    head, chain = build_mac_shuffle_head(two, generation=generation, folded=folded)
    last = run_arx(
        expand_schedule(seed_schedule(build_shuffle(two, head=head, chain=chain))),
        mix=mix,
        initial=ADI_CIPHER.arx_initial,
    )
    subtracts = ADI_CIPHER.mac_source_first_subtract
    put_context_words(
        context,
        at=ADI_CIPHER.mac_source_final_at,
        words=(
            (subtracts[0] - last.first_output) & WORDS.word_mask,
            last.words[2],
            (subtracts[1] - last.words[1]) & WORDS.word_mask,
            last.words[0],
        ),
        xors=constant_words(ADI_CIPHER.mac_source_final_words),
    )
    put_context_words(
        context,
        at=ADI_CIPHER.mac_source_final_second_at,
        words=(
            (subtracts[2] - last.second_output) & WORDS.word_mask,
            last.words[5],
            (subtracts[3] - last.words[4]) & WORDS.word_mask,
            (subtracts[4] - last.words[3]) & WORDS.word_mask,
        ),
        xors=constant_words(ADI_CIPHER.mac_source_final_second_words),
    )


def run_mac_first_source(two: bytes, *, mix: Sequence[int]) -> tuple[int, ...]:
    """The first run: the client secret's thirty-two bytes XORed with a constant, twice the constant after them, through
    the schedule and `arx`; its eight words are what the run ended with, in the order the context takes them, five of
    them subtracted from fixed words."""
    source = bytearray(ADI_CIPHER.mac_source_seed_bytes)
    first = constant(ADI_CIPHER.mac_source_xor_words)
    for index in range(ADI_CIPHER.mac_source_xored_bytes):
        source[index] = two[index] ^ first[index % ADI_CIPHER.constant_bytes]
    source[ADI_CIPHER.mac_source_xored_bytes : ADI_CIPHER.mac_source_second_at] = constant(
        ADI_CIPHER.mac_source_second_words
    )
    source[ADI_CIPHER.mac_source_second_at :] = constant(ADI_CIPHER.mac_source_third_words)
    run = run_arx(expand_schedule(seed_schedule(bytes(source))), mix=mix, initial=ADI_CIPHER.arx_initial)
    subtracts = ADI_CIPHER.mac_source_first_subtract
    return (
        (subtracts[0] - run.first_output) & WORDS.word_mask,
        run.words[2],
        (subtracts[1] - run.words[1]) & WORDS.word_mask,
        run.words[0],
        (subtracts[2] - run.second_output) & WORDS.word_mask,
        run.words[5],
        (subtracts[3] - run.words[4]) & WORDS.word_mask,
        (subtracts[4] - run.words[3]) & WORDS.word_mask,
    )


def fold_mac_source(first: tuple[int, ...], *, mix: Sequence[int]) -> tuple[int, ...]:
    """The second and third runs: fifteen rows out of the first run's words squeezed into thirty-two bytes, then a third
    run whose eight words are folded with the second's into the context's `0x2e0` rows."""
    buffer = build_mac_buffer(first, rows=build_mac_rows(first))
    second = run_arx(expand_schedule(seed_schedule(bytes(buffer) * 2)), mix=mix, initial=ADI_CIPHER.arx_initial)
    seed = mac_third_seed()
    third = run_arx(
        expand_schedule(seed_schedule(seed, first_word=read_word(seed, at=0))),
        mix=mix,
        initial=mac_third_initial(second),
    )
    first_slot = (
        second.words[2]
        ^ constant_words(ADI_CIPHER.mac_source_second_slots[0][0])[ADI_CIPHER.mac_source_second_slots[0][1]]
    )
    second_slot = (
        second.words[0]
        ^ constant_words(ADI_CIPHER.mac_source_second_slots[1][0])[ADI_CIPHER.mac_source_second_slots[1][1]]
    )
    third_slot = (
        second.words[5]
        ^ constant_words(ADI_CIPHER.mac_source_second_slots[2][0])[ADI_CIPHER.mac_source_second_slots[2][1]]
    )
    subtracts = ADI_CIPHER.mac_source_fold_subtract
    return (
        (((second.first_output + ADI_CIPHER.mac_source_out_add) - third.first_output) & WORDS.word_mask)
        ^ ADI_CIPHER.mac_source_fold_xor,
        (third.words[2] ^ first_slot) ^ WORDS.word_mask,
        (((second.words[1] - subtracts[0]) - third.words[1]) & WORDS.word_mask) ^ ADI_CIPHER.mac_source_fold_xor,
        (third.words[0] ^ second_slot) ^ WORDS.word_mask,
        (((ADI_CIPHER.mac_source_out_subtract - second.second_output) - third.second_output) & WORDS.word_mask)
        ^ ADI_CIPHER.mac_source_fold_xor,
        (third.words[5] ^ third_slot) ^ WORDS.word_mask,
        (((second.words[4] - subtracts[1]) - third.words[4]) & WORDS.word_mask) ^ ADI_CIPHER.mac_source_fold_xor,
        (((second.words[3] - subtracts[2]) - third.words[3]) & WORDS.word_mask) ^ ADI_CIPHER.mac_source_fold_xor,
    )


def build_mac_rows(first: tuple[int, ...]) -> list[int]:
    """The sixty-four words the second run's buffer is squeezed from: fifteen rows of the first run's words, two more of
    two of them, the rest left zero."""
    rows = [0] * ADI_CIPHER.schedule_words
    for at, places, words_at in ADI_CIPHER.mac_source_rows:
        put_row_words(rows, at=at, words=[first[place] for place in places], xors=constant_words(words_at))
    penultimate_row, last_row = ADI_CIPHER.mac_buffer_last_rows
    rows[penultimate_row] = first[3] ^ ADI_CIPHER.mac_source_last_xor[0]
    rows[last_row] = first[0] ^ ADI_CIPHER.mac_source_last_xor[1]
    return rows


def build_mac_buffer(first: tuple[int, ...], *, rows: Sequence[int]) -> bytearray:
    """The second run's thirty-two bytes: shifts of pairs of the rows, added, XORed and folded to a byte each."""
    buffer = bytearray(ADI_CIPHER.schedule_seed_words * ADI_CIPHER.lanes // 2)
    first_words = constant_words(ADI_CIPHER.mac_source_rows[0][2])
    third_words = constant_words(ADI_CIPHER.mac_source_rows[2][2])
    buffer[0] = (
        (
            ((first[2] >> ADI_CIPHER.mac_source_buffer_first_shift) + ADI_CIPHER.mac_source_buffer_add)
            ^ (first[1] ^ third_words[0])
        )
        ^ ADI_CIPHER.mac_source_buffer_xors[0]
    ) & WORDS.byte_mask
    first_mixed = first[3] ^ first_words[0]
    second_mixed = first[3] ^ first_words[1]
    buffer[1] = (
        (
            ((first_mixed ^ ADI_CIPHER.mac_source_fold_xor) >> ADI_CIPHER.mac_source_buffer_second_shifts[0])
            + ADI_CIPHER.mac_source_buffer_add
        )
        ^ (second_mixed >> ADI_CIPHER.mac_source_buffer_second_shifts[1])
        ^ ADI_CIPHER.mac_source_buffer_xors[1]
    ) & WORDS.byte_mask
    for index in range(2, len(buffer)):
        shift = ADI_CIPHER.arx_word_multiplier * (index % ADI_CIPHER.lanes)
        high = rows[ADI_CIPHER.arx_word_multiplier * index] ^ ADI_CIPHER.mac_source_fold_xor
        low = rows[ADI_CIPHER.arx_word_multiplier * index + 1] ^ ADI_CIPHER.mac_source_fold_xor
        buffer[index] = (
            ((high >> ADI_CIPHER.mac_source_buffer_shifts[shift]) + ADI_CIPHER.mac_source_buffer_add)
            ^ (low >> ADI_CIPHER.mac_source_buffer_shifts[shift + 1])
            ^ ADI_CIPHER.mac_source_buffer_xors[2]
        ) & WORDS.byte_mask
    return buffer


def mac_third_seed() -> bytes:
    """The four constant blocks the third run starts from."""
    return b"".join(constant(address) for address in ADI_CIPHER.mac_source_third_seed)


def mac_third_initial(second: ArxResult) -> list[int]:
    """The third run's eight starting words out of the second run's."""
    subtracts = ADI_CIPHER.mac_source_first_subtract
    first = constant_words(ADI_CIPHER.mac_source_third_first_words)
    second_words = constant_words(ADI_CIPHER.mac_source_third_second_words)
    first_indexes = ADI_CIPHER.mac_source_third_first_indexes
    second_indexes = ADI_CIPHER.mac_source_third_second_indexes
    return [
        second.words[0] ^ first[first_indexes[0]],
        ((subtracts[1] - second.words[1]) & WORDS.word_mask) ^ first[first_indexes[1]],
        second.words[2] ^ first[first_indexes[2]],
        ((subtracts[0] - second.first_output) & WORDS.word_mask) ^ first[first_indexes[3]],
        ((subtracts[3] - second.words[4]) & WORDS.word_mask) ^ second_words[second_indexes[0]],
        second.words[5] ^ second_words[second_indexes[1]],
        ((subtracts[2] - second.second_output) & WORDS.word_mask) ^ second_words[second_indexes[2]],
        ((subtracts[4] - second.words[3]) & WORDS.word_mask) ^ second_words[second_indexes[3]],
    ]


def build_mac_shuffle_head(two: bytes, *, generation: int, folded: tuple[int, ...]) -> tuple[bytes, int]:
    """The eight bytes the shuffle starts with, and the chain it starts from: the generation's four lanes
    written over words of the third run, and its seventh byte the low byte of the chain's own word."""
    generation &= WORDS.word_mask
    first_product, second_product, third_product, fourth_product = generation_products(generation)
    first_lane = lane_in_word(
        folded[1], multiplied=first_product * ADI_CIPHER.lane_multipliers[0], generation=generation
    )
    second_lane = lane_in_word(
        folded[0], multiplied=third_product * ADI_CIPHER.lane_multipliers[1], generation=generation
    )
    third_lane = lane_in_word(
        folded[7], multiplied=second_product * ADI_CIPHER.lane_multipliers[2], generation=generation
    )
    fourth_lane = lane_in_word(
        folded[4], multiplied=fourth_product * ADI_CIPHER.lane_multipliers[3], generation=generation
    )
    chain, chain_byte = start_shuffle_chain(two, word=fourth_lane)
    return (
        bytes(
            (
                (first_lane >> ADI_CIPHER.byte_shift) & WORDS.byte_mask,
                first_lane & WORDS.byte_mask,
                (third_lane >> ADI_CIPHER.byte_shift) & WORDS.byte_mask,
                third_lane & WORDS.byte_mask,
                (second_lane >> ADI_CIPHER.byte_shift) & WORDS.byte_mask,
                second_lane & WORDS.byte_mask,
                (fourth_lane >> ADI_CIPHER.byte_shift) & WORDS.byte_mask,
                chain_byte,
            )
        ),
        chain,
    )


def lane_in_word(kept: int, *, multiplied: int, generation: int) -> int:
    """A word whose low sixteen bits become one of the generation's lanes, added to the generation first, so a carry may
    reach the bits kept."""
    value = (((kept & ~WORDS.short_mask) | (multiplied & WORDS.short_mask)) + generation) & WORDS.word_mask
    return (value & ~WORDS.short_mask) | ((value & WORDS.short_mask) ^ ADI_CIPHER.lanes_high)


def sign_one_time_password(generation: int, *, one: bytes, two: bytes) -> bytes:
    """The sixteen-byte signature, from the filled context, through six rounds of nine steps and a last whitening."""
    context = bytearray(ADI_CIPHER.mac_context_bytes)
    build_mac_source(context, two=two, generation=generation)
    build_mac_table(one, context=context)
    hashed = mix_mac_context(context)
    build_mac_keys(context)
    words = run_mac_rounds(context, hashed=hashed)
    return whiten_mac_output(context, hashed=hashed, words=words)


def mix_mac_context(context: bytearray) -> list[int]:
    """The first rows: forty words out of two rows of the context, and the eight the table box left, byte-swapped and
    copied into two rows of their own."""
    for row in range(ADI_CIPHER.mac_mixed_rows):
        write_word(
            context,
            at=ADI_CIPHER.mac_mixed_at + WORDS.word_bytes * row,
            value=swap_bytes(
                read_word(context, at=ADI_CIPHER.mac_mixed_sources[0] + WORDS.word_bytes * row)
                ^ read_word(context, at=ADI_CIPHER.mac_mixed_sources[1] + WORDS.word_bytes * row)
            ),
        )
    hashed = [
        swap_bytes(read_word(context, at=ADI_CIPHER.mac_hash_at + WORDS.word_bytes * index))
        for index in range(ADI_CIPHER.mac_hashed_words)
    ]
    for at, first, step in ADI_CIPHER.mac_hash_rows:
        for lane in range(ADI_CIPHER.lanes):
            write_word(context, at=at + WORDS.word_bytes * lane, value=hashed[first + step * lane])
    return hashed


def build_mac_keys(context: bytearray) -> None:
    """Twenty-four keys at `0x10`: each a word of the context's `0x2c0` rows through two sets of tables, the first four
    folded with the hashed words and the mixed rows."""
    high = tuple(word_table(address) for address in ADI_CIPHER.mac_high_tables)
    low = tuple(word_table(address) for address in ADI_CIPHER.mac_low_tables)
    first_words = constant(ADI_CIPHER.mac_keys_first_words)
    other_words = constant(ADI_CIPHER.mac_keys_other_words)
    for row in range(ADI_CIPHER.mac_keys_rows):
        value = read_word(context, at=ADI_CIPHER.mac_keys_source_at + WORDS.word_bytes * row)
        if row < ADI_CIPHER.mac_keys_shared:
            value ^= read_word(context, at=ADI_CIPHER.mac_hash_rows[0][0] + WORDS.word_bytes * row)
        key = mix_word(mix_word(value, tables=high), tables=low)
        if row < ADI_CIPHER.mac_keys_shared:
            key ^= read_word(first_words, at=WORDS.word_bytes * row)
            key ^= (
                read_word(context, at=ADI_CIPHER.mac_mixed_at + WORDS.word_bytes * row) ^ ADI_CIPHER.mac_keys_first_xor
            )
        else:
            key ^= read_word(other_words, at=WORDS.word_bytes * (row % ADI_CIPHER.lanes))
        write_word(context, at=ADI_CIPHER.mac_keys_at + WORDS.word_bytes * row, value=key)


def run_mac_rounds(context: bytearray, *, hashed: Sequence[int]) -> tuple[int, ...]:
    """Six rounds of nine steps over four words; each round ends in four staged words, which the next round starts
    from."""
    tail = build_mac_tails(context)
    sieve = [constant(address) for address in ADI_CIPHER.mac_sieve_words]
    step_tables = tuple(word_table(address) for address in ADI_CIPHER.mac_step_tables)
    stage_tables = tuple(word_table(address) for address, _ in ADI_CIPHER.mac_stage_tables)
    first, second, third, fourth = ADI_CIPHER.mac_round_start
    round_index = 0
    while True:
        keys_at = ADI_CIPHER.mac_keys_at + ADI_CIPHER.mac_keys_stride * round_index
        first ^= read_word(context, at=keys_at)
        fourth ^= read_word(context, at=keys_at + WORDS.word_bytes)
        second ^= read_word(context, at=keys_at + 2 * WORDS.word_bytes)
        third ^= read_word(context, at=keys_at + 3 * WORDS.word_bytes)
        next_first = next_second = next_third = next_fourth = 0
        for step in range(ADI_CIPHER.mac_sieve_rounds):
            next_first, next_second, next_third, next_fourth = mac_round_step(
                (first, second, third, fourth), line=tail[step], sieve_bytes=sieve[step], tables=step_tables
            )
            first, second, third, fourth = next_first, next_third, next_fourth, next_second
        words = mac_round_dwords(
            (next_first, next_second, next_third, next_fourth),
            hashed=hashed,
            tables=step_tables,
            stage_tables=stage_tables,
        )
        round_index += 1
        if round_index == ADI_CIPHER.mac_rounds:
            return words
        first, second, third, fourth = (
            (words[place] ^ xor) ^ feedback for place, xor, feedback in ADI_CIPHER.mac_feedback
        )


def build_mac_tails(context: bytearray) -> list[list[int]]:
    """The nine tails: four words of the context's rows from `0x80`, each XORed with a word of a constant, the
    constant's words taken from the last."""
    tail = []
    for step, words_at in enumerate(ADI_CIPHER.mac_tail_words):
        source = read_words(context, at=ADI_CIPHER.mac_tail_source_at + ADI_CIPHER.mac_tail_stride * step)
        words = constant(words_at)
        tail.append(
            [
                source[index] ^ read_word(words, at=WORDS.word_bytes * (ADI_CIPHER.lanes - 1 - index))
                for index in range(ADI_CIPHER.lanes)
            ]
        )
    return tail


def mac_round_step(
    state: Sequence[int], *, line: Sequence[int], sieve_bytes: bytes, tables: Sequence[tuple[int, ...]]
) -> tuple[int, ...]:
    """One of a round's nine steps: four new words, each four lookups out of the state's words with the sieve's bytes
    XORed in, and one of the tail's words."""
    return tuple(
        line[output]
        ^ reduce(xor, step_lookups(state, output=output, words=words, sieve_bytes=sieve_bytes, tables=tables), 0)
        for output, words in enumerate(ADI_CIPHER.mac_step_words)
    )


def step_lookups(
    state: Sequence[int], *, output: int, words: Sequence[int], sieve_bytes: bytes, tables: Sequence[tuple[int, ...]]
) -> Iterable[int]:
    """The four table lookups one output word is XORed from: each table reads one byte position of one state word, under
    the sieve byte of that output word and that table."""
    for table in range(ADI_CIPHER.lanes):
        position = ADI_CIPHER.mac_step_byte_positions[table]
        yield tables[table][
            byte_of(state[words[table]], position=position) ^ sieve_bytes[ADI_CIPHER.lanes * output + table]
        ]


def mac_round_dwords(
    state: Sequence[int],
    *,
    hashed: Sequence[int],
    tables: Sequence[tuple[int, ...]],
    stage_tables: Sequence[tuple[int, ...]],
) -> tuple[int, ...]:
    """The four words a round ends in, each one staged word folded with a hashed word and a constant: the step's four
    words through its tables, a byte each with an XOR, and a constant."""
    staged_words = []
    for index in range(ADI_CIPHER.lanes):
        word = ADI_CIPHER.mac_work_adds[index]
        for table, position, lanes, xors in zip(
            ADI_CIPHER.mac_work_tables,
            ADI_CIPHER.mac_work_positions,
            ADI_CIPHER.mac_work_lanes,
            ADI_CIPHER.mac_work_xors,
            strict=True,
        ):
            word ^= tables[table][byte_of(state[(index + lanes) % ADI_CIPHER.lanes], position=position) ^ xors[index]]
        staged_words.append(staged(word, tables=stage_tables))
    return tuple(
        staged_words[source] ^ hashed[source] ^ xor
        for source, xor in zip(ADI_CIPHER.mac_round_word_sources, ADI_CIPHER.mac_output_hash_xor, strict=True)
    )


def staged(word: int, *, tables: Sequence[tuple[int, ...]]) -> int:
    """A word through four word tables, one byte each, in the order the tables are named."""
    return (
        tables[0][byte_of(word, position=3)]
        ^ tables[1][byte_of(word, position=0)]
        ^ tables[2][byte_of(word, position=1)]
        ^ tables[3][byte_of(word, position=2)]
    )


def whiten_mac_output(context: bytearray, *, hashed: Sequence[int], words: tuple[int, ...]) -> bytes:
    """Last four words: the rounds' four words and rows of the context through a byte table, XORed with the hashed
    words, and written byte-swapped."""
    output_table = byte_table(ADI_CIPHER.mac_output_table)

    def mixed_bytes(word: int) -> int:
        return sum(
            output_table[byte_of(word, position=position)] << (BITS_PER_BYTE * position)
            for position in range(ADI_CIPHER.lanes)
        )

    out = []
    for index, (place, at, context_xor, hash_xor) in enumerate(ADI_CIPHER.mac_output_lanes):
        mixed = (
            mixed_bytes(words[place] ^ read_word(context, at=at) ^ context_xor)
            ^ hashed[ADI_CIPHER.mac_output_hashed_at + index]
            ^ hash_xor
        )
        out.append(swap_bytes(mixed))
    return b"".join(word.to_bytes(WORDS.word_bytes, "little") for word in out)


def build_one_time_password(metadata: bytes, *, client_secret: bytes, unix_seconds: int) -> bytes:
    """The password for a request made at this moment: a signature over Apple's metadata that changes every thirty
    seconds."""
    generation = unix_seconds // ADI_CIPHER.one_time_password_seconds & WORDS.word_mask
    one = metadata.ljust(ADI_CIPHER.one_time_password_metadata_bytes, b"\x00")
    signature = sign_one_time_password(generation, one=one, two=client_secret)
    out = bytearray(ADI_CIPHER.one_time_password_bytes)
    out[ADI_CIPHER.one_time_password_version_at] = ADI_CIPHER.one_time_password_version
    out[ADI_CIPHER.one_time_password_signature_length_at] = ADI_CIPHER.one_time_password_signature_bytes
    out[
        ADI_CIPHER.one_time_password_signature_at : ADI_CIPHER.one_time_password_signature_at
        + ADI_CIPHER.one_time_password_signature_bytes
    ] = signature
    flavor_at = ADI_CIPHER.one_time_password_flavor_at
    out[flavor_at : flavor_at + 2] = ADI_CIPHER.one_time_password_flavor.to_bytes(2, "big")
    return bytes(out)
