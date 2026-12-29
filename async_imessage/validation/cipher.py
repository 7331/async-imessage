from collections.abc import Sequence
import importlib.resources
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

LITTLE_ENDIAN_SHORT = struct.Struct("<H")
LITTLE_ENDIAN_WORD = struct.Struct("<I")
LITTLE_ENDIAN_LONG = struct.Struct("<Q")

FIRST_WORD_ROWS = (0x0A, 0x1A0, 3368, 3496)
SECOND_WORD_ROWS = (0x00, 0x40, 4576, 4064)
SIGNATURE_SEEDS = bytes.fromhex("0d1d0b2109111b051507191f03170f13")

SIGNATURE_TABLE_OFFSETS = tuple(
    (50788 + 1024 * slot) >> 2
    for slot in bytes.fromhex(
        "2037061d34031a31400f263d0c233a09182f46152c43122938071e35041b320110273e0d"
        "243b0a213047162d44132a41081f36051c330219283f0e253c0b223900172e45142b4211"
    )
)
INITIAL_ROWS = (
    (1, 0, 5),
    (4, 13, 6),
    (6, 10, 9),
    (15, 7, 8),
    (16, 4, 13),
    (11, 1, 7),
    (13, 14, 14),
    (14, 11, 1),
    (9, 8, 11),
    (0, 5, 4),
    (5, 2, 10),
    (12, 15, 0),
    (8, 12, 15),
    (3, 9, 12),
    (10, 6, 2),
    (2, 3, 3),
)
MIX_ROWS = (
    (0x0E, 0x0F, 0x0B, True),
    (0x0C, 0x0D, 0x0A, False),
    (0x0C, 0x0D, 0x0A, True),
    (0x06, 0x07, 0x10, True),
    (0x04, 0x05, 0x00, True),
    (0x00, 0x01, 0x08, True),
    (0x1A, 0x1B, 0x04, True),
    (0x12, 0x13, 0x09, True),
    (0x18, 0x19, 0x0D, True),
    (0x08, 0x09, 0x06, True),
    (0x16, 0x17, 0x05, True),
    (0x10, 0x11, 0x02, True),
    (0x1E, 0x1F, 0x0F, True),
    (0x1C, 0x1D, 0x0C, True),
    (0x0A, 0x0B, 0x01, True),
    (0x02, 0x03, 0x0E, True),
)
ROUND_WORD_LOOKUPS = (
    ((3, 13), (2, 10), (1, 7), (0, 15)),
    ((7, 16), (6, 9), (5, 0), (4, 3)),
    ((1, 4), (0, 8), (2, 11), (3, 14)),
    ((7, 12), (6, 2), (5, 6), (4, 5)),
)
ROUND_EXPANSIONS = (0, 1, 1, 2, 2, 2, 5, 3, 3)
RECORD_LAYOUT = (
    (0, 2),
    (1, 0),
    (0, 1),
    (2, 3),
    (3, 1),
    (1, 1),
    (1, 2),
    (3, 2),
    (0, 0),
    (2, 1),
    (2, 0),
    (0, 3),
    (3, 0),
    (3, 3),
    (1, 3),
    (2, 2),
    (0, 0),
)
MERGE_CONSTANTS = (1, 2, 3, 4, 0x52, 0x53, 0x54, 0x55, 0xA3, 0xA4, 0xA5, 0xA6, 0xF4, 0xF5, 0xF6, 0xF7)
CHAIN_MODULUS = 0xFFFF_FFFB
HARDWARE_SCRAMBLE_BLOCKS = 384
AES_BLOCK_BYTES = 16


class ValidationCipher:
    """Absinthe/NAC cipher for validation requests, session-info decryption, and stamp signing."""

    HARDWARE_MAXIMUM_BYTES = 0x17C

    def __init__(self) -> None:
        files = importlib.resources.files("async_imessage.validation")
        scramble = files.joinpath("scramble_tables.bin").read_bytes()
        self.scramble_prefix = scramble[:16]
        self.scramble_third = scramble[16:272]
        self.scramble_first = scramble[272:528]
        self.scramble_second = scramble[528:784]
        self.scramble_fourth = scramble[784:1040]
        self.sign_tables_1 = files.joinpath("sign_tables_1.bin").read_bytes()
        self.signature_words = memoryview(self.sign_tables_1).cast("I")
        self.blocks = self.sign_tables_1[9828 : 9828 + 40960]
        self.round_offsets = struct.unpack_from("<9Q", self.sign_tables_1, 0)
        self.staging_selectors = struct.unpack_from("<16Q", self.sign_tables_1, 9572)
        self.staging_rows = tuple(value >> 2 for value in struct.unpack_from("<16Q", self.sign_tables_1, 9700))
        self.block_selectors = struct.unpack_from("<17Q", self.sign_tables_1, 124516)
        self.block_modes = struct.unpack_from("<17Q", self.sign_tables_1, 124652)
        first_table = self.sign_tables_1[125044 : 125044 + 256]
        second_table = self.sign_tables_1[125300 : 125300 + 256]
        middle_table = self.sign_tables_1[72 : 72 + 256]
        outer_table = self.sign_tables_1[124788 : 124788 + 256]
        self.scatter_first_map = bytes(first_table[index] ^ second_table[index] for index in range(256))
        self.scatter_second_map = bytes(middle_table[outer_table[index] ^ 0xA4] ^ 0x82 for index in range(256))

    def read_word(self, data: bytes | bytearray, *, at: int) -> int:
        return LITTLE_ENDIAN_WORD.unpack_from(data, at)[0]

    def read_signature_long(self, *, offset: int, index: int) -> int:
        return LITTLE_ENDIAN_LONG.unpack_from(self.sign_tables_1, offset + 8 * index)[0]

    def read_signature_short(self, *, offset: int, index: int) -> int:
        return LITTLE_ENDIAN_SHORT.unpack_from(self.sign_tables_1, offset + 2 * index)[0]

    def encrypt_session_request(self, inner_key: bytes, *, outer_key: bytes, slot: bytes) -> bytes:
        plaintext = (b"\x02\x00\x00\x00\x01" + inner_key).ljust(32, b"\x00")
        return Cipher(algorithms.AES128(outer_key), modes.CBC(slot)).encryptor().update(plaintext)

    def decrypt_session_info(
        self, session_info: bytes, *, inner_key: bytes, server_certificate_bytes: int = 79
    ) -> tuple[bytes, bytes]:
        body_at = 21
        certificate_at = body_at + int.from_bytes(session_info[17:body_at], "big")
        payload = (
            Cipher(algorithms.AES128(inner_key), modes.CBC(session_info[1:17]))
            .decryptor()
            .update(session_info[body_at:certificate_at])
        )
        return payload[2:578], session_info[certificate_at : certificate_at + server_certificate_bytes]

    def build_chain(self, body: bytes) -> list[int]:
        positions = ((0xEA, 0xFA), (0xE4, 0xF4), (0xED, 0xFD), (0xE6, 0xF6))
        chain = [0] * 13
        chain[0] = sum(
            (body[first] ^ body[second]) << (8 * (3 - position)) for position, (first, second) in enumerate(positions)
        )
        for index in range(1, 13):
            previous = chain[index - 1]
            chain[index] = ((((previous * previous) & 0xFFFF_FFFF_FFFF_FFFF) + 1) & 0xFFFF_FFFF_FFFF_FFFF) % (
                CHAIN_MODULUS
            )
        return chain

    def build_value_table(self, chain: Sequence[int], *, masks: int) -> list[int]:
        base = masks ^ (chain[12] & 0xFFFF_FFFF)
        table = [0] * 256
        for index in range(256):
            value = base
            for bit in range(8):
                if index & (1 << bit):
                    value ^= chain[4 + bit] & 0xFFFF_FFFF
            table[index] = value
        return table

    def read_key_step(self, key_byte: int) -> int:
        match key_byte:
            case 0x01:
                return 5
            case 0x18:
                return 3
            case 0x24:
                return 1
            case _:
                raise ValueError(f"unexpected signature key map byte {key_byte:#x}")

    def build_key_map(self, body: bytes) -> bytes:
        output = bytearray(176)
        bases = (0x00, 0x14, 0x28, 0x46)
        last_column = 3
        for index in range(16):
            quarter = index >> 2
            base = bases[index & 3]
            for column in range(4):
                at = 4 * column + quarter
                output[11 * index + column] = (body[0x30 + at] ^ body[0xE0 + at]) % (base + 7) & 3
                output[11 * index + 4 + column] = (body[0xF0 + at] ^ body[0x30 + at]) % (base + 9) & 3
                if column < last_column:
                    output[11 * index + 8 + column] = (body[0xC0 + at] ^ body[0x30 + at]) % (base + 5) & 3
        cursor = body[0x31] ^ body[0xC1]
        maximum_weight = 32
        short_code = 0x24
        code_weights = ((0x18, 3), (0x18, 3), (0x01, 5), (short_code, 1))
        reductions = {0x01: 4, 0x18: 2}
        for column in range(11):
            weight = 0
            for row in range(16):
                at = 11 * row + column
                output[at], added = code_weights[output[at]]
                weight += added
            step = 0
            while weight > maximum_weight:
                at = 11 * ((cursor + 5 * step) & 0xF) + column
                if (reduction := reductions.get(output[at])) is not None:
                    weight -= reduction
                    output[at] = short_code
                step += 1
        return bytes(output)

    def build_permutations(self, table: Sequence[int]) -> tuple[list[int], list[int]]:
        signature = self.sign_tables_1
        first_table = signature[328 : 328 + 256]
        second_table = signature[72 : 72 + 256]
        third_table = signature[584 : 584 + 256]
        first = [0] * 256
        second = [0] * 256
        for index in range(256):
            value = table[index]
            first[second_table[first_table[index] ^ 0xA4]] = value
            second[third_table[index] ^ second_table[index]] = value
        return first, second

    def build_key_bytes(self, body: bytes, *, key_map: bytes) -> bytearray:
        mixed = self.sign_tables_1[4704 : 4704 + 4608]
        output = bytearray(544)
        carried = 0
        for group in range(9):
            chunk = self.read_signature_short(offset=9536, index=group)
            skip = self.read_signature_short(offset=9554, index=group)
            row_offset = 0x200 * group
            cumulative = 0
            for column in range(16):
                step_length = self.read_key_step(key_map[1 + group + 11 * column])
                base = skip + cumulative
                first_index = (carried + base) % 576
                second_index = (skip + 1 + cumulative + first_index) % 576
                total = (body[first_index] + body[second_index]) & 0xFF
                at = SIGNATURE_SEEDS[column] + chunk
                output[at] = total
                from_table = 0
                from_body = 0
                for index in range(step_length):
                    from_table ^= mixed[row_offset + 0x20 * column + ((cumulative + index) & 0xF)]
                    from_body ^= body[base + index]
                output[at + 1] = ((from_table ^ from_body) - total) & 0xFF
                carried = second_index
                cumulative += step_length
        for index in range(14):
            source = 16 * self.read_signature_long(offset=9312, index=index)
            at = self.read_signature_long(offset=9424, index=index)
            output[at : at + 16] = body[source : source + 16]
        return output

    def build_mapped_words(
        self, body: bytes, *, key_map: bytes, key_bytes: bytes | bytearray, table: Sequence[int], flags: int
    ) -> tuple[list[int], list[int]]:
        short_code = 0x24
        skip_one_from, skip_two_from = 5, 13
        first_words = [0] * 16
        second_words = [0] * 16
        for target, flags_mask, rows in ((first_words, flags, FIRST_WORD_ROWS), (second_words, 0, SECOND_WORD_ROWS)):
            map_at, body_at, longs_at, mix_table_at = rows
            mix_table = self.sign_tables_1[mix_table_at : mix_table_at + 512]
            position = 0
            for row in range(16):
                key_byte = key_map[map_at + 11 * row]
                count = self.read_key_step(key_byte)
                if key_byte != short_code:
                    value = 0
                    for index in range(count):
                        value ^= body[body_at + position + index] ^ mix_table[0x20 * row + ((position + index) & 0xF)]
                    target[self.read_signature_long(offset=longs_at, index=row)] = flags_mask ^ table[value]
                position += count
        for row in range(16):
            if key_map[0x0A + 11 * row] == short_code:
                destination = self.read_signature_long(offset=FIRST_WORD_ROWS[2], index=row)
                row_bytes = 4 * row
                first_words[destination] = self.read_word(key_bytes, at=0x140 + row_bytes) ^ self.read_word(
                    key_bytes, at=0xE0 + (row_bytes & 0xC)
                )
            if key_map[11 * row] == short_code:
                skipped = row + (0 if row < skip_one_from else 1 if row < skip_two_from else 2)
                destination = self.read_signature_long(offset=SECOND_WORD_ROWS[2], index=row)
                second_words[destination] = self.read_word(key_bytes, at=0xF0 + 4 * skipped) ^ self.read_word(
                    key_bytes, at=0xE0 + 4 * (skipped % 4)
                )
        return first_words, second_words

    def build_round_selectors(self, key_bytes: bytes | bytearray) -> tuple[list[int], bytes]:
        round_selectors = [0] * 36
        masks = (0xEC, 0xED, 0xEE, 0xFF)
        for base in range(0, 0x24, 4):
            for group in range(4):
                word = 0
                for byte in range(4):
                    index = base + 0x24 * group + byte
                    selected = ((index | 0xF0) + 0xF0) & masks[byte]
                    word |= (key_bytes[selected] ^ key_bytes[0xF0 + 0x24 * group + base + byte]) << (8 * byte)
                round_selectors[base + group] = word
        differences = bytearray(16)
        first_register, second_register, third_register = 7, 0, 2
        for index in range(16):
            fourth = (first_register & 0xF) + 0xA1 - ((~(2 * index)) & 2)
            first_index = (fourth & 0x2F) ^ 0x231
            second_index = (((third_register & 0xF) + ((second_register & 6) ^ 2) + 0x1D) & 0xEF) ^ 0x23
            high = key_bytes[first_index] ^ key_bytes[fourth ^ 0xA1]
            low = key_bytes[second_index | 0x210] ^ key_bytes[0xD0 + second_index]
            differences[index] = (high - low) & 0xFF
            first_register += 3
            second_register += 6
            third_register += 0xB
        return round_selectors, bytes(differences)

    def build_scatter_overrides(
        self, body: bytes, *, table: Sequence[int], inverse_masks: int
    ) -> tuple[int, dict[int, int]]:
        if (count := ((body[202] ^ body[250]) << 8) | (body[195] ^ body[243])) == 0:
            raise ValueError("validation body scatters to zero slots")
        overrides: dict[int, int] = {}
        value = 0xB0
        for index, entry in enumerate(table):
            overrides[(entry & inverse_masks) % count] = (value ^ 0xB0) & 0xFF
            next_value = (2 * (index + 1)) & 0xFF
            value = (((0xA0 - (next_value & 0x60)) | 0x11) + index) & 0xFF
        return count, overrides

    def build_region(self, round_selectors: Sequence[int], *, differences: bytes) -> bytes:
        selectors = self.sign_tables_1[840 : 840 + 992]
        slices = ((0x00, 0xE9), (0xF0, 0xEF), (0x1E0, 0xF1), (0x2E0, 0xFB))
        return bytes(
            selectors[base + round_selectors[20 + index] % modulus] ^ differences[4 * index + byte]
            for index in range(4)
            for byte, (base, modulus) in enumerate(slices)
        )

    def build_buffer_specs(self, key_bytes: bytes | bytearray) -> tuple[tuple[int, int], ...]:
        specs = [(0, 0)] * 16
        for iteration in range(16):
            quarter = iteration >> 2
            remainder = iteration & 3
            place = 13 * quarter + 4 * remainder
            mixed_place = (place & 0xF) + ((0x1E - 2 * place) & 0x16) + 0x15
            first_index = mixed_place ^ 0x2B
            second_index = 0x140 + ((mixed_place & 0x2F) ^ 0xFB)
            seed = (
                (
                    (key_bytes[first_index] ^ key_bytes[second_index])
                    - (key_bytes[second_index] ^ key_bytes[second_index - 0x140])
                )
                & 0xFF
            ) ^ 0x59
            specs[quarter + 4 * remainder] = (0x9000 + (place & 0xF) * 256, seed)
        return tuple(specs)

    def read_scatter_entry(self, index: int, *, body: bytes, overrides: dict[int, int]) -> int:
        if (entry := overrides.get(index)) is not None:
            return entry
        return body[(3 * body[index % 576] + index + 2) % 576]

    def run_cipher_round(
        self,
        rows: list[int],
        *,
        record: list[int],
        feedback: int,
        constants: tuple[int, ...],
        key_bytes: bytes | bytearray,
        round_selectors: Sequence[int],
        round_index: int,
    ) -> int:
        signature_words = self.signature_words
        at = self.round_offsets[round_index]
        folded = rows[7] ^ rows[3] ^ (key_bytes[at + 0x14] + key_bytes[at + 0x15])
        mixed = [
            (
                ((key_bytes[at + first_offset] + key_bytes[at + second_offset]) ^ rows[row])
                ^ (0x38 if xor_feedback else 0)
            )
            & 0xFF
            for first_offset, second_offset, row, xor_feedback in MIX_ROWS
        ]
        mixed.insert(6, folded & 0xFF)
        table_base = round_index * 8
        selector_base = 4 * (8 - round_index)
        words = [0, 0, 0, 0]
        for place, lookups in enumerate(ROUND_WORD_LOOKUPS):
            word = round_selectors[selector_base + place]
            for slot, byte_index in lookups:
                word ^= signature_words[SIGNATURE_TABLE_OFFSETS[table_base + slot] + mixed[byte_index]]
            words[place] = word
        expansion = ROUND_EXPANSIONS[round_index]
        difference = (
            feedback
            ^ record[17 * expansion + 16]
            ^ record[17 * expansion + 8]
            ^ mixed[1]
            ^ ((words[1] >> 16) & 0xFF)
            ^ 0x5C
        )
        fixed_slot = 8
        expected = [
            difference
            if place == fixed_slot
            else (((words[word_index] >> (8 * byte_position)) & 0xFF) ^ (difference if place == 0 else 0))
            for place, (word_index, byte_position) in enumerate(RECORD_LAYOUT)
        ]
        rows[17:32] = expected[:15]
        rounds_with_blocks = 8
        if round_index < rounds_with_blocks:
            record[17 * (round_index + 1) : 17 * (round_index + 2)] = expected
            blocks = self.blocks
            block_selectors = self.block_selectors
            block_modes = self.block_modes
            round_shift = 64 + 64 * round_index
            feedback_row = 3
            for index in range(17):
                if index == fixed_slot:
                    continue
                pointer = 256 * ((round_shift + 5 * block_selectors[index]) % 144)
                value = blocks[pointer + (expected[index] ^ (difference if index == 0 else 0))]
                if (mode := block_modes[index]) == feedback_row:
                    value ^= 0x38
                rows[mode] = value
            second = rows[11] ^ rows[4] ^ feedback ^ rows[1] ^ 0x64
            rows[7] = second
            rows[3] ^= second
            answer = 0
        else:
            first_constant, second_constant, third_constant, fourth_constant = constants
            value = (((expected[12] ^ 0x1C) - first_constant + fourth_constant) & 0xFF) ^ expected[13]
            value = (((value + third_constant - expected[14]) & 0xFF) ^ second_constant) + expected[15]
            answer = value & 0xFF
        record[:17] = expected
        return answer

    def derive_mid_run_feedback(self, region: bytes, *, chain: Sequence[int]) -> tuple[int, int]:
        low = ((chain[8] ^ 5) + ~region[9] + region[8]) & 0xFF
        carry = (((-((low * 2 + 2) & 0xFF)) & 0xCC) + low + 0x9B) ^ chain[9] ^ 0x99
        high = ((((chain[10] - region[13]) & 0xFF) + (carry & 0xFF)) & 0xFF) ^ region[15]
        high = (high + (chain[11] ^ 0x7F) + 0x81) & 0xFF
        other = (((chain[4] ^ 0xF4) - region[6] + region[1]) & 0xFF) ^ chain[5]
        answer = ((((chain[6] + 0x80 - region[3]) & 0xFF) + other) & 0xFF) ^ region[14]
        return (answer + 0x80 - chain[7]) & 0xFF, high

    def validate_signature_inputs(self, body: bytes, *, blob: bytes, body_bytes: int) -> None:
        blob_maximum_bytes = 0x1BE8 - 0x1600
        if len(body) != body_bytes:
            raise ValueError(f"validation body is {len(body)} bytes, expected {body_bytes}")
        if not blob:
            raise ValueError("blob to sign is empty")
        if len(blob) % AES_BLOCK_BYTES:
            raise ValueError(f"blob of {len(blob)} bytes is not a multiple of {AES_BLOCK_BYTES}")
        if len(blob) > blob_maximum_bytes:
            raise ValueError(f"blob of {len(blob)} bytes exceeds maximum {blob_maximum_bytes}")

    def build_run_masks(self, body: bytes, *, key_bytes: bytes | bytearray) -> tuple[bytes, bytes]:
        round_seeds = bytes(
            (
                (
                    (key_bytes[0x210 + lane] ^ key_bytes[0x200 + lane])
                    + (key_bytes[0x210 + lane] ^ key_bytes[0xD0 + lane])
                )
                & 0xFF
            )
            ^ 0x38
            for lane in range(16)
        )
        final_masks = (
            key_bytes[0x202] ^ key_bytes[0x212],
            key_bytes[0x007] ^ key_bytes[0x207],
            0x24,
            key_bytes[0x00B] ^ key_bytes[0x0DB],
            key_bytes[0x205] ^ key_bytes[0x215],
            0x11,
            key_bytes[0x0D3] ^ key_bytes[0x213],
        )
        output_masks = bytes(
            final_masks[selector]
            for index in range(8)
            for value in (body[0xE0 + index] ^ body[0xF0 + index],)
            for selector in (value % 7, value // 7 % 7)
        )
        return round_seeds, output_masks

    def run_signature_rounds(
        self,
        rows: list[int],
        *,
        block_chain: Sequence[int],
        differences: bytes,
        region: bytes,
        key_bytes: bytes | bytearray,
        round_selectors: Sequence[int],
    ) -> tuple[list[int], int]:
        first = (((block_chain[0] ^ 0xF2) + differences[2] - differences[0]) & 0xFF) ^ block_chain[1]
        second = ((((block_chain[2] - differences[11]) & 0xFF) + first) & 0xFF) ^ differences[12]
        feedback = ((second - block_chain[3]) & 0xFF) ^ 0x9B
        record = [((block_chain[(3 + 7 * index) % 16] + index) & 0xFF) ^ 0x58 for index in range(17)] + [0] * 136
        initial_feedback = rows[16] ^ rows[12] ^ rows[1]
        rows[7] = initial_feedback
        rows[3] ^= initial_feedback ^ 0x38
        first_feedback, second_feedback = self.derive_mid_run_feedback(region, chain=block_chain)
        constants = tuple(region[at] for at in (4, 5, 7, 10))
        last = 0
        for round_index in range(9):
            value = self.run_cipher_round(
                rows,
                record=record,
                feedback=feedback,
                constants=constants,
                key_bytes=key_bytes,
                round_selectors=round_selectors,
                round_index=round_index,
            )
            match round_index:
                case 3:
                    feedback = first_feedback ^ 0x9B
                case 7:
                    feedback = second_feedback ^ 0x9B
                case 8:
                    last = value
        return record, last

    def sign_validation_body(self, body: bytes, *, random: bytes, blob: bytes, body_bytes: int = 576) -> bytes:
        self.validate_signature_inputs(body, blob=blob, body_bytes=body_bytes)
        chain = self.build_chain(body)
        masks = sum(1 << ((chain[position] & 7) + 8 * position) for position in range(4))
        inverse_masks = ~masks & 0xFFFF_FFFF
        table = self.build_value_table(chain, masks=masks)
        first_permutation, second_permutation = self.build_permutations(table)
        count, overrides = self.build_scatter_overrides(body, table=table, inverse_masks=inverse_masks)
        key_map = self.build_key_map(body)
        key_bytes = self.build_key_bytes(body, key_map=key_map)
        first_words, second_words = self.build_mapped_words(
            body, key_map=key_map, key_bytes=key_bytes, table=table, flags=chain[12] & 0xFFFF_FFFF
        )
        round_selectors, differences = self.build_round_selectors(key_bytes)
        region = self.build_region(round_selectors, differences=differences)
        round_seeds, output_masks = self.build_run_masks(body, key_bytes=key_bytes)
        buffer_specs = self.build_buffer_specs(key_bytes)
        blocks = self.blocks
        first_map = self.scatter_first_map
        second_map = self.scatter_second_map
        staging_rows = self.staging_rows
        staging_selectors = self.staging_selectors
        special_slot = 10
        block_chain = [random[index] ^ blob[index] for index in range(16)]
        result = bytes(16)
        runs = len(blob) // AES_BLOCK_BYTES
        for run in range(runs):
            rows = [0] * 32
            for buffer_index, (target, chain_index, row) in enumerate(INITIAL_ROWS):
                table_offset, seed = buffer_specs[buffer_index]
                slot = ((first_permutation[block_chain[chain_index]] ^ first_words[row]) & inverse_masks) % count
                rows[target] = blocks[
                    table_offset + (first_map[self.read_scatter_entry(slot, body=body, overrides=overrides)] ^ seed)
                ]
            record, last = self.run_signature_rounds(
                rows,
                block_chain=block_chain,
                differences=differences,
                region=region,
                key_bytes=key_bytes,
                round_selectors=round_selectors,
            )
            output = bytearray(16)
            for index in range(16):
                raw_selector = record[staging_selectors[index]]
                table_base = 0x1400 * (index >> 2) + 0x500 * (index & 3)
                if index == special_slot:
                    selector = raw_selector ^ record[8]
                    table_word = second_permutation[blocks[table_base + selector] ^ round_seeds[index]]
                    low = (selector ^ last) & 0xFF
                    value = (
                        table_word
                        ^ second_permutation[region[index]]
                        ^ second_words[staging_rows[index]]
                        ^ second_permutation[selector]
                        ^ second_permutation[0]
                        ^ second_permutation[low]
                        ^ second_permutation[last & 0xFF]
                    )
                else:
                    table_word = second_permutation[blocks[table_base + raw_selector] ^ round_seeds[index]]
                    value = table_word ^ second_permutation[region[index]] ^ second_words[staging_rows[index]]
                slot = (value & inverse_masks) % count
                entry = self.read_scatter_entry(slot, body=body, overrides=overrides)
                prefix = (((~(slot >> 1)) & 0xE6) + (slot >> 2) + 0xD) & 0xFF
                output[index] = (((slot >> 2) ^ prefix ^ second_map[entry] ^ 0x71) ^ output_masks[index]) & 0xFF
            result = bytes(output)
            if run + 1 < runs:
                block_chain = [result[index] ^ blob[16 * (run + 1) + index] for index in range(16)]
        return result

    def merge_step(self, first: bytes, *, second: bytes) -> bytes:
        first_table = self.scramble_first
        second_table = self.scramble_second
        third_table = self.scramble_third
        fourth_table = self.scramble_fourth
        state = bytearray(second[:64] + self.scramble_prefix)
        for index in range(80):
            state[index] = (fourth_table[(state[index] + index) & 0xFF] + index) & 0xFF
        for round_index in range(4):
            round_step = 0x51 * round_index
            state[0] ^= (second_table[state[0x37]] + first_table[state[0x4B]] + round_step) & 0xFF
            for index in range(4):
                state[1 + index] ^= (
                    second_table[state[0x38 + index]]
                    + first_table[state[0x4C + index]]
                    + MERGE_CONSTANTS[4 * round_index + index]
                ) & 0xFF
            previous_step = 25
            for index in range(5, 80):
                previous = index - previous_step if index >= previous_step else index + 80 - previous_step
                state[index] ^= (
                    first_table[state[index - 5]] + second_table[state[previous]] + index + round_step
                ) & 0xFF
        for index in range(80):
            state[index] = (third_table[state[index]] + index) & 0xFF
        return bytes(state[index] ^ first[index] for index in range(64))

    def scramble_body(self, data: bytes, *, random_padding: bytes) -> bytes:
        limit = self.HARDWARE_MAXIMUM_BYTES
        if not data or len(data) > limit:
            raise ValueError(f"hardware data is {len(data)} bytes, expected between 1 and {limit}")
        if len(data) + len(random_padding) != limit:
            raise ValueError(f"hardware data and padding are {len(data) + len(random_padding)} bytes, expected {limit}")
        buffer = len(data).to_bytes(4, "big") + data + random_padding
        parts = []
        for start in range(0, HARDWARE_SCRAMBLE_BLOCKS, 128):
            chain = [buffer[start : start + 64], buffer[start + 64 : start + 128]]
            for _ in range(7):
                chain.append(self.merge_step(chain[-2], second=chain[-1]))
            parts.append(chain[-2] + chain[-1])
        return b"".join(parts)
