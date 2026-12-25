from pydantic import BaseModel

from async_imessage.configuration import WORDS
from async_imessage.sign_in.constants import GRAND_SLAM


class ADICipherProtocol(BaseModel, frozen=True):
    """The constants of Apple's provisioning ciphers. Each table goes by its address in Apple's own library."""

    block_bytes: int = 16
    table_entries: int = 256
    # Base virtual addresses of the two bundled CoreADI table blobs.
    tables_base: int = 0x24DCC0
    constants_base: int = 0x1A0800
    # The session context `init_session` builds from a spim payload: the decoded payload, then eight word tables
    # and eight byte tables of 256 entries.
    session_context_bytes: int = 0x28F0
    spim_header_bytes: int = 8
    spim_payload_bytes: int = 240
    ptm_seed_bytes: int = 16
    ptm_header_bytes: int = 24
    client_secret_bytes: int = 32
    machine_identifier_bytes: int = 60
    cpim_version: int = 5
    cpim_initial_value_bytes: int = 16
    cpim_tail_bytes: int = 12
    cpim_seal_constant: bytes = bytes.fromhex("3795020c05f77009cbfeaa78a5bcb3175bad60b9deaaaa8d")
    # The cpim ends with the spim's trailing bytes from the sixteenth to the seventy-sixth, so it needs that many.
    cpim_trailing_at: int = 16
    cpim_trailing_end: int = 76
    # Plaintext PTM layout: 4-byte metadata length, metadata, 4-byte gap, then the echoed 32-byte client gate.
    ptm_gate_offset_bytes: int = 8
    # The 28-byte `X-Apple-I-MD`: a version byte at 3, the signature's length at 7, the signature from 8, and the
    # flavor as a big-endian `u16` at 26.
    one_time_password_bytes: int = 28
    one_time_password_version: int = 5
    one_time_password_version_at: int = 3
    one_time_password_signature_bytes: int = 16
    one_time_password_signature_length_at: int = 7
    one_time_password_signature_at: int = 8
    one_time_password_flavor_at: int = 26
    one_time_password_flavor: int = 1
    one_time_password_seconds: int = 30
    # The password reads the metadata up to this many bytes, zero-padded.
    one_time_password_metadata_bytes: int = 0x190

    # ADI block ciphers: four 32-bit words per block across nine table-driven rounds.
    lanes: int = 4
    rounds: int = 9
    constant_bytes: int = WORDS.word_bytes * lanes

    # The spim payload's decoding (`decode_spim`).
    spim_ingest_xor: bytes = bytes.fromhex("86819acb16052f643dce6839d5d98253")
    spim_ingest_tables: tuple[int, ...] = (0x2597C0, 0x2596C0, 0x2599C0, 0x2598C0)
    spim_first_words: int = 0x1A5B10
    spim_round_words: tuple[int, ...] = (
        0x1A4750,
        0x1A2780,
        0x1A3770,
        0x1A5290,
        0x1A2220,
        0x1A5550,
        0x1A4410,
        0x1A5B20,
        0x1A57F0,
    )
    spim_chain_start: int = 0x1A2A00
    spim_last_words: int = 0x1A4760
    spim_chain_words: int = 0x1A3E80
    join_tables: tuple[int, ...] = (0x256EC0, 0x256AC0, 0x2566C0, 0x2562C0)
    shifted_join_tables: tuple[int, ...] = (0x2556C0, 0x255AC0, 0x2552C0, 0x255EC0)

    # `ingest`: the first mixing of a block under the ptm cipher's tables, which also chains its blocks.
    ingest_xor: tuple[int, ...] = (0x54F532EA, 0x2A1BFBF2, 0x61D5F556, 0x07D1FC1D)
    ingest_tables: tuple[int, ...] = (0x2622C0, 0x262AC0, 0x2626C0, 0x262EC0)

    # The session context `init_session` builds.
    session_key_at: int = 0xB0
    session_signature: tuple[int, ...] = (
        22,
        62,
        13,
        59,
        48,
        25,
        6,
        8,
        29,
        23,
        4,
        12,
        7,
        47,
        37,
        38,
        63,
        49,
        27,
        18,
        34,
        31,
        32,
        42,
        39,
        16,
        46,
        1,
        55,
        30,
        33,
        26,
        5,
        28,
        57,
        24,
        17,
        54,
        53,
        43,
        35,
        56,
        58,
        15,
        3,
        51,
        0,
        19,
        36,
        60,
        21,
        11,
        50,
        40,
        45,
        20,
        41,
        44,
        2,
        9,
        10,
        14,
        52,
        61,
    )
    session_key_bytes: int = len(session_signature)
    session_first_constants: tuple[int, ...] = (0x1A4770, 0x1A24B0, 0x1A3780, 0x1A4420)
    session_second_constants: tuple[int, ...] = (0x1A34B0, 0x1A0EB0, 0x1A5800, 0x1A0BD0)
    session_key_tables: tuple[int, ...] = (0x25A7C0, 0x25A9C0, 0x25A8C0, 0x25A6C0)
    session_fold_first: tuple[tuple[int, ...], ...] = ((6, 0), (0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6), (7, 7))
    session_fold_offsets: tuple[int, ...] = (8, 16, 24, 40, 32, 48, 56)
    session_fold_bits: int = 8
    # The four byte tables the folds fill straight: a fold, a byte table, the XOR on the folded byte, the XOR on the
    # table's answer, and which of the context's eight byte tables it fills.
    session_folded_rows: tuple[tuple[int, ...], ...] = (
        (0, 0x2598C0, 0xCB, 0x1C, 2),
        (1, 0x2599C0, 0xE9, 0xF1, 3),
        (2, 0x2596C0, 0x27, 0xB8, 0),
        (3, 0x2597C0, 0x90, 0x1E, 1),
    )
    # The four the folds scatter into: a fold, a byte table and the XOR on its argument, the XOR on the index it picks
    # and the XOR on the value written, and the table it fills.
    session_scattered_rows: tuple[tuple[int, ...], ...] = (
        (7, 0x2598C0, 0xDF, 0x08, 0x00, 7),
        (6, 0x2599C0, 0xA1, 0x4B, 0x00, 6),
        (5, 0x2596C0, 0x14, 0x43, 0x12, 5),
        (4, 0x2597C0, 0x08, 0x20, 0x00, 4),
    )
    session_box_base: int = 0x20F0
    session_box_bytes: int = table_entries
    # The eight word tables: the table of arguments, the XOR on an argument, where the table is written, which of the
    # eight byte tables indexes it, the XOR on that index, the XOR on the value, and the first argument of the first.
    session_word_rows: tuple[tuple[int, ...], ...] = (
        (0x2592C0, 0xCD, 0x00F0, 2, 0x21, 0x3483C86D),
        (0x258EC0, 0x26, 0x04F0, 3, 0x8F, 0x82902656),
        (0x258AC0, 0x91, 0x08F0, 0, 0x52, 0xF2B7A9E0),
        (0x2586C0, 0x8A, 0x0CF0, 1, 0x48, 0x7160FBAD),
        (0x2582C0, 0xFA, 0x10F0, 0, 0x52, 0x45F49EB1),
        (0x257EC0, 0x90, 0x14F0, 1, 0x48, 0x3BD92F65),
        (0x257AC0, 0xE0, 0x18F0, 2, 0x21, 0x0FDDC438),
        (0x2576C0, 0x96, 0x1CF0, 3, 0x8F, 0x4DF60CB6),
    )
    session_first_argument: int = 0xB17F8DC5

    # Session cipher block ingestion: lane word XORs and per-byte table lookup XOR masks.
    encrypt_ingest_order: tuple[tuple[int, ...], ...] = ((0, 8), (1, 12), (2, 0), (3, 4))
    encrypt_ingest: dict[int, tuple[int, tuple[int, ...]]] = {
        0: (0x1DC3032F, (0x68, 0x3A, 0x54, 0x82)),
        4: (0x63B3D12E, (0x83, 0x95, 0xED, 0xC2)),
        8: (0xA772AB1D, (0xE3, 0x52, 0x56, 0x1D)),
        12: (0xF156A067, (0x35, 0xBD, 0x04, 0x69)),
    }
    # Each byte of the word, from the least significant up, goes through one byte table and is looked up in one
    # table of the context.
    encrypt_ingest_tables: tuple[int, ...] = (0x259DC0, 0x259CC0, 0x259BC0, 0x259AC0)
    encrypt_ingest_bases: tuple[int, ...] = (0x22F0, 0x23F0, 0x20F0, 0x21F0)
    encrypt_initial_words: int = 0x1A41B0
    # Context word offsets mixed with the chained state in wire lane order.
    encrypt_first_keys: tuple[int, ...] = (8, 0xC, 4, 0)
    encrypt_first_lanes: tuple[int, ...] = (0, 1, 3, 2)
    encrypt_first_xor: tuple[int, ...] = (0x669B24CB, 0xF257F9B5, 0x0E340D47, 0xC80F1D02)
    encrypt_round_words: tuple[int, ...] = (
        0x1A2A10,
        0x1A3A30,
        0x1A1100,
        0x1A0EC0,
        0x1A5020,
        0x1A24C0,
        0x1A24D0,
        0x1A31C0,
        0x1A34F0,
    )
    encrypt_round_tables: tuple[int, ...] = (0x0F0, 0x4F0, 0x8F0, 0xCF0)
    encrypt_final_tables: tuple[int, ...] = (0x18F0, 0x1CF0, 0x10F0, 0x14F0)
    encrypt_final_keys_at: int = 0xA0
    encrypt_permutation: tuple[int, ...] = (0, 1, 3, 2)
    encrypt_round_end_lanes: tuple[int, ...] = (0, 1, 3, 2)
    encrypt_final_words: int = 0x1A3A40
    # Output word byte extraction: byte table, context index table, index XOR, and byte position (MSB first).
    encrypt_output_rows: tuple[tuple[int, ...], ...] = (
        (0x2575C0, 0x24F0, 0x50, 3),
        (0x2574C0, 0x25F0, 0xAC, 2),
        (0x2573C0, 0x26F0, 0x80, 1),
        (0x2572C0, 0x27F0, 0x82, 0),
    )
    encrypt_chain_xor: tuple[int, ...] = (0x099B2D2C, 0x0F8E4FCD, 0x58A1D6B2, 0x2EA87554)

    # `encsec`: sealing the client secret for the cpim.
    seal_ingest: dict[int, int] = {8: 0x1A9BD3B4, 12: 0xCFBDBC9D, 0: 0x3C690967, 4: 0xE8902ED5}
    seal_ingest_tables: tuple[int, ...] = (0x25AAC0, 0x25ABC0, 0x25ADC0, 0x25ACC0)
    seal_chain_start: tuple[int, ...] = (0x18BEC8B9, 0xE88A4A73, 0x2DE7A2A5, 0xF081A453)
    seal_first_xor: tuple[int, ...] = (0xDD037774, 0x8279C0E3, 0x4A4BBC3F, 0xFC774B32)
    seal_round_words: tuple[int, ...] = (
        0x1A2EE0,
        0x1A34C0,
        0x1A2EF0,
        0x1A2C20,
        0x1A4A80,
        0x1A31A0,
        0x1A34D0,
        0x1A5560,
        0x1A4780,
    )
    seal_round_tables: tuple[int, ...] = (0x267EC0, 0x267AC0, 0x2676C0, 0x2672C0)
    seal_previous_tables: tuple[int, ...] = (0x266EC0, 0x266AC0, 0x2666C0, 0x2662C0)
    seal_next_xor: tuple[int, ...] = (0xD0437EA3, 0xD5E72963, 0x286B9800, 0xD55D8B72)
    seal_final_words: int = 0x1A1BE0
    # Sealed output byte tables and byte positions in shift order.
    seal_output_tables: tuple[tuple[int, ...], ...] = ((0x25B1C0, 3), (0x25AEC0, 0), (0x25B0C0, 2), (0x25AFC0, 1))
    seal_output_xor: tuple[int, ...] = (0xB55E5ED8, 0x29ED6F36, 0xC6845CE3, 0xEB88ED9A)

    # `spim_map_signature`: the spim's first sixteen trailing bytes, mapped, for the cpim's seal.
    signature_map_xor: tuple[int, ...] = (0x19B25BBD, 0x9EEA07D0, 0x5C67CBDE, 0xD0F30213)
    signature_map_first_words: int = 0x1A16E0
    signature_map_permutation: tuple[int, ...] = (2, 3, 0, 1)
    signature_map_ingest_tables: tuple[tuple[int, ...], ...] = (
        (0x25A1C0, 3),
        (0x259FC0, 2),
        (0x259EC0, 1),
        (0x25A0C0, 0),
    )
    signature_map_ingest_words: int = 0x1A5810
    signature_map_round_words: tuple[int, ...] = (
        0x1A16F0,
        0x1A5B30,
        0x1A52A0,
        0x1A34E0,
        0x1A5570,
        0x1A1F60,
        0x1A2C30,
        0x1A4790,
        0x1A5820,
    )
    signature_map_round_tables: tuple[int, ...] = (0x264EC0, 0x264AC0, 0x2646C0, 0x2642C0)
    signature_map_final_tables: tuple[int, ...] = (0x265EC0, 0x265AC0, 0x2656C0, 0x2652C0)
    signature_map_final_words: int = 0x1A31B0
    signature_map_output_tables: tuple[tuple[int, ...], ...] = (
        (0x25A5C0, 3),
        (0x25A4C0, 2),
        (0x25A3C0, 1),
        (0x25A2C0, 0),
    )
    signature_map_output_xor: tuple[int, ...] = (0xE4DF5F73, 0x1472A937, 0x6BF137C7, 0x3B7AB732)

    # The ptm cipher's key, from the 16 bytes the session seals Apple's `tk` into (`init_mix`, `phase_a`, `stage43`,
    # `key_schedule`, `derive_k0` to `derive_k4`).
    mix_xor: tuple[int, ...] = (0xC92BCEF6, 0xB3C05BDC, 0x7848E9EC, 0xD1E6F246)
    mix_tables: tuple[tuple[int, ...], ...] = ((0x25FCC0, 0), (0x25FBC0, 1), (0x25FDC0, 2), (0x25FAC0, 3))
    mix_words: int = 0x1A5830
    mix_round_tables: tuple[int, ...] = (0x260AC0, 0x25FEC0, 0x2602C0, 0x2606C0)
    mix_round_words: tuple[int, ...] = (
        0x1A1C00,
        0x1A2C40,
        0x1A1F80,
        0x1A2230,
        0x1A13D0,
        0x1A2790,
        0x1A1110,
        0x1A5B50,
        0x1A13E0,
    )
    stage_round_tables: tuple[int, ...] = (0x25DAC0, 0x25DEC0, 0x25E2C0, 0x25E6C0)
    stage_round_words: int = 0x1A19B0
    stage_second_tables: tuple[int, ...] = (0x25D6C0, 0x25D7C0, 0x25D8C0, 0x25D9C0)
    stage_third_tables: tuple[int, ...] = (0x25D2C0, 0x25D3C0, 0x25D4C0, 0x25D5C0)
    stage_second_xor: bytes = bytes.fromhex("66981c7f7cb78f6bade1c029004fc370")
    stage_third_words: int = 0x1A3E90
    schedule_tables: tuple[int, ...] = (0x25CAC0, 0x25C2C0, 0x25CEC0, 0x25C6C0)
    # Initial ten schedule words: two 16-byte constant blocks plus two literal 32-bit words.
    schedule_first_words: tuple[int, ...] = (0x1A3790, 0x1A3210, 0x80237707, 0x89F00877)
    schedule_second_words: tuple[int, ...] = (0x1A47A0, 0x1A52B0, 0x4D62EA33, 0x03363763)
    schedule_key_words: int = 10
    schedule_folded_keys: int = 6
    schedule_seventh_round: int = 7
    schedule_skipped_lane: int = 2
    schedule_last_two_rounds: int = 8
    schedule_last_round: int = 9
    schedule_odd: int = 1
    schedule_folded_until: int = 1
    first_key_words: tuple[int, ...] = (0x1A4CE0, 0x1A47B0, 0x600672AC, 0x77D810CD)
    first_key_folds: tuple[tuple[int, ...], ...] = (
        (1, 2, 3),
        (2, 3),
        (3,),
        (),
        (4,),
        (4, 5),
        (4, 5, 6),
        (),
        (8,),
        (8, 9),
    )
    first_key_second_fold_from: int = 7
    second_key_first_words: int = 0x1A52C0
    second_key_second_words: int = 0x1A47C0
    second_key_last_xor: tuple[int, ...] = (0x98564777, 0xB1E6E0BC)
    third_key_words: tuple[int, ...] = (0x1A13F0, 0x1A1120, 0xBBA29590, 0xE3AB739F)
    fourth_key_first_words: int = 0x1A5840
    fourth_key_second_words: int = 0x1A2F00
    fourth_key_last_xor: tuple[int, ...] = (0x8F438EE4, 0x1D1474BF)
    fifth_key_words: int = 0x1A1C10
    key_buffer_bytes: int = 48
    key_word_at: int = 0x20
    key_last_word_at: int = 0x24

    # `docrypt`: the ptm cipher's rounds, and the chaining of its blocks.
    ptm_round_words: tuple[int, ...] = (
        0x1A31D0,
        0x1A19A0,
        0x1A5B40,
        0x1A31E0,
        0x1A1F70,
        0x1A5580,
        0x1A31F0,
        0x1A09A0,
        0x1A3200,
    )
    ptm_chain_tables: tuple[int, ...] = (0x25B2C0, 0x25B6C0, 0x25BAC0, 0x25BEC0)
    ptm_round_tables: tuple[int, ...] = (0x2632C0, 0x263EC0, 0x2636C0, 0x263AC0)
    ptm_first_words: int = 0x1A2A20
    ptm_chain_words: int = 0x1A1BF0
    ptm_final_tables: tuple[int, ...] = (0x2612C0, 0x2616C0, 0x261AC0, 0x261EC0)
    ptm_final_words: int = 0x1A3C60
    # PTM output byte tables and byte positions in shift order.
    ptm_output_tables: tuple[tuple[int, ...], ...] = ((0x2611C0, 3), (0x2610C0, 2), (0x260FC0, 1), (0x260EC0, 0))
    ptm_output_xor: tuple[int, ...] = (0x2965BC00, 0x1664B0A2, 0x84F08D8C, 0x52E41983)
    ptm_key_permutation: tuple[int, ...] = (0, 3, 2, 1)
    # Key buffer read order for final PTM output whitening.
    ptm_key_lanes: tuple[int, ...] = (1, 2, 3, 0)
    ptm_output_key_tables: tuple[int, ...] = (0x25F2C0, 0x25F6C0, 0x25EAC0, 0x25EEC0)

    # One-time password ARX cipher: 64 steps over eight 32-bit words with wrapping arithmetic.
    mac_context_bytes: int = 0x320
    schedule_words: int = 64
    schedule_seed_words: int = 16
    schedule_seed_bytes: int = schedule_seed_words * WORDS.word_bytes
    schedule_seed_xor: int = 0x77777777
    # The expansion's SHA-256-like sums: the two rotations and the right shift each of the two halves is made of,
    # and how many words back each looks.
    schedule_small_sum_rotations: tuple[int, ...] = (7, 18)
    schedule_small_sum_shift: int = 3
    schedule_large_sum_rotations: tuple[int, ...] = (17, 19)
    schedule_large_sum_shift: int = 10
    schedule_lookbacks: tuple[int, ...] = (2, 7, 15, 16)
    arx_add: int = 0x6F5D3D27
    arx_initial: tuple[int, ...] = (
        0x16A4E72B,
        0x42B9AB8C,
        0x95A2BD45,
        0xCC9F011E,
        0x460B9FE5,
        0x0364E21C,
        0x5E7AA279,
        0x499B3B76,
    )
    arx_last_step: int = schedule_words - 1
    arx_word_multiplier: int = 2
    arx_shifts: tuple[int, ...] = (13, 2, 10)
    arx_sixth_shifts: tuple[int, ...] = (7, 6, 11)

    # The shuffle, its chain, and the generation's arithmetic.
    shuffle_fixed_words: int = 0x1A4740
    shuffle_mark_at: int = 55
    shuffle_mark: int = 0xF7
    shuffle_tail: bytes = bytes([0x77] * 6) + bytes([0x76, 0xCF])
    shuffle_rounds: int = 19
    shuffle_per_round: int = 5
    shuffle_first_base: int = 8
    shuffle_first_index: int = 3
    shuffle_stride: int = 10
    shuffle_period: int = 55
    chain_byte_xors: tuple[int, ...] = (0x33, 0x6D, 0x77, 0xB)
    chain_xor: int = 0xFFFFFF98
    chain_multiplier: int = 0x44
    lanes_high: int = 0x7777
    # The generation's four products: what each is shifted by, and what the low sixteen bits of each are multiplied
    # by where they are written, in the order the registers `ebpv`, `esiv`, `r15dv`, `r11dv` take them.
    generation_shifts: tuple[int, ...] = (32, 60, 57, 61)
    generation_low_bits: int = 29
    lane_multipliers: tuple[int, ...] = (0x308F, 0xE329, 0x4467, 0xC259)
    lane_multipliers_high: tuple[int, ...] = (0x12E0A56B, 0x1B39AEB3, 0x7B85EE89, 0x9C715473)

    # The table box (`gen_table`).
    mac_table_bytes: int = 0x190
    mac_table_chunks: int = 25
    mac_table_ingest_tables: tuple[int, ...] = (0x2551C0, 0x2550C0, 0x254FC0, 0x254EC0)
    mac_table_ingest_shifts: tuple[int, ...] = (24, 16, 8, 0)
    mac_table_lanes: tuple[tuple[int, ...], ...] = (
        (0xFC, 0x30, 0x19, 0x9F),
        (0xD4, 0x10, 0x0D, 0x3A),
        (0x48, 0x30, 0x89, 0x6B),
        (0x12, 0xC5, 0x6D, 0x89),
    )
    mac_table_first_xor: tuple[int, ...] = (0x5FDFF073, 0x948C2D71, 0x5F1A4C6E, 0xB026A63D)
    mac_table_round_words: tuple[int, ...] = (
        0x1A1BC0,
        0x1A2200,
        0x1A29D0,
        0x1A29E0,
        0x1A4A70,
        0x1A1F20,
        0x1A4190,
        0x1A2EC0,
        0x1A5AF0,
    )
    mac_table_round_g: tuple[int, ...] = (0x254AC0, 0x2546C0, 0x2542C0, 0x253EC0)
    mac_table_round_f: tuple[int, ...] = (0x2532C0, 0x2536C0, 0x252EC0, 0x253AC0)
    mac_table_chain_start: tuple[int, ...] = (0x303D36A2, 0xEEE34595, 0x94EDC694, 0x93DE8DB0)
    mac_table_chain_xor: tuple[int, ...] = (0x8BAEA5EC, 0x8AF594DE, 0x19BFC026, 0x60A97028)
    mac_table_final_words: int = 0x1A5D80
    mac_table_output_words: int = 0x1A3170
    mac_table_output_tables: tuple[int, ...] = (0x252AC0, 0x252BC0, 0x252CC0, 0x252DC0)
    mac_table_scatter_base: int = 0x130
    mac_table_scatter_bytes: int = 0x180
    mac_table_scatter_entries_bytes: int = 0xC00
    mac_table_scatter_entry_bytes: int = 8
    mac_table_scatter_sum_at: tuple[int, ...] = (0x122, 0x13F, 0x0E, 0x124)
    mac_table_scatter_branch: int = 2
    mac_table_scatter_branch_mask: int = 6
    mac_table_scatter_case_mask: int = 7
    mac_table_scatter_case_subtract: int = 0
    mac_table_scatter_case_low_byte: int = 1
    mac_table_scatter_step: int = 0x12

    # The source words (`gen_source`).
    mac_source_mix_table: int = 0x24E8C0
    mac_source_seed_bytes: int = schedule_seed_bytes
    mac_source_xor_words: int = 0x1A3180
    mac_source_xored_bytes: int = 32
    mac_source_second_at: int = 48
    mac_source_second_words: int = 0x1A4730
    mac_source_third_words: int = 0x1A1F30
    # What five of the first run's words are subtracted from, as `run_mac_first_source` takes them.
    mac_source_first_subtract: tuple[int, ...] = (0xCC9F011E, 0x42B9AB8C, 0xA1855D85, 0x460B9FE5, 0x499B3B76)
    # The context rows the first run's words and the folded third run's words go into, and the constant each of the
    # first run's rows is XORed with.
    mac_source_first_at: int = 0x2C0
    mac_source_first_words: int = 0x1A1BD0
    mac_source_first_second_at: int = 0x2D0
    mac_source_first_second_words: int = 0x1A2ED0
    mac_source_folded_at: int = 0x2E0
    mac_source_folded_second_at: int = 0x2F0
    # The context rows the fourth run's words go into, and their constants.
    mac_source_final_at: int = 0x300
    mac_source_final_words: int = 0x1A1BD0
    mac_source_final_second_at: int = 0x310
    mac_source_final_second_words: int = 0x1A2ED0
    # Fifteen rows of four words out of the eight, each XORed with a constant: where the row goes, which words, and
    # the constant.
    mac_source_rows: tuple[tuple[int, tuple[int, ...], int], ...] = (
        (2, (3, 3, 7, 4), 0x1A43F0),
        (6, (5, 5, 6, 6), 0x1A0980),
        (10, (1, 0, 7, 1), 0x1A5B00),
        (14, (7, 2, 2, 3), 0x1A0BB0),
        (18, (7, 5, 7, 6), 0x1A2ED0),
        (22, (1, 7, 6, 0), 0x1A3E40),
        (26, (5, 2, 7, 3), 0x1A1F40),
        (30, (3, 4, 2, 5), 0x1A3C40),
        (34, (3, 7, 7, 0), 0x1A2480),
        (38, (5, 1, 6, 2), 0x1A3750),
        (42, (1, 4, 7, 5), 0x1A13B0),
        (46, (7, 6, 2, 7), 0x1A3E50),
        (50, (7, 1, 7, 2), 0x1A13C0),
        (54, (1, 3, 6, 4), 0x1A2740),
        (58, (5, 6, 7, 7), 0x1A0BC0),
    )
    mac_source_last_xor: tuple[int, ...] = (0x22585F05, 0x34FCB82E)
    mac_source_fold_xor: int = 0x34FCB82E
    # The XORs on the buffer's bytes: the first, the second, and every one after them.
    mac_source_buffer_xors: tuple[int, ...] = (0x59, 0x43, 0x77)
    mac_source_buffer_add: int = 0x2A
    mac_source_buffer_first_shift: int = 16
    mac_source_buffer_second_shifts: tuple[int, ...] = (8, 24)
    mac_source_buffer_shifts: tuple[int, ...] = (0x10, 0x00, 0x08, 0x18, 0x10, 0x10, 0x08, 0x08)
    mac_source_second_slots: tuple[tuple[int, ...], ...] = ((0x1A1BD0, 1), (0x1A1BD0, 3), (0x1A2ED0, 1))
    mac_source_third_seed: tuple[int, ...] = (0x1A3C50, 0x1A4740, 0x1A4740, 0x1A5D90)
    # The third run's eight starting words: two constants, and which word of each the eight are XORed with.
    mac_source_third_first_words: int = 0x1A4CC0
    mac_source_third_second_words: int = 0x1A34A0
    mac_source_third_first_indexes: tuple[int, ...] = (3, 2, 1, 0)
    mac_source_third_second_indexes: tuple[int, ...] = (2, 1, 0, 3)
    mac_source_fold_subtract: tuple[int, ...] = (0x42B9AB8D, 0x460B9FE6, 0x499B3B77)
    mac_source_out_add: int = 0x3360FEE1
    mac_source_out_subtract: int = 0xA1855D84

    byte_shift: int = 8

    # The last rounds (`gen_otp`): one step's four words, each read out of the four state words and
    # the four tables by this table (the state word each table reads, per output word), the byte of it each table
    # takes, and the two rows the second run's buffer ends with.
    mac_step_words: tuple[tuple[int, ...], ...] = ((3, 1, 2, 0), (1, 2, 0, 3), (2, 0, 3, 1), (0, 3, 1, 2))
    mac_step_byte_positions: tuple[int, ...] = (2, 1, 0, 3)
    mac_buffer_last_rows: tuple[int, ...] = (62, 63)
    mac_mixed_rows: int = 40
    mac_mixed_sources: tuple[int, ...] = (0x210, 0x160)
    mac_mixed_at: int = 0x70
    mac_hash_at: int = 0x130
    mac_hashed_words: int = 2 * lanes
    mac_hash_rows: tuple[tuple[int, ...], ...] = ((0x120, 4, 1), (0x110, 3, -1))
    mac_keys_at: int = 0x10
    mac_keys_rows: int = 24
    mac_keys_shared: int = 4
    mac_keys_source_at: int = 0x2C0
    mac_keys_stride: int = 0x10
    # High-byte lookup tables indexed by byte position (3, 0, 1, 2).
    mac_high_tables: tuple[int, ...] = (0x251EC0, 0x2526C0, 0x2522C0, 0x251AC0)
    mac_low_tables: tuple[int, ...] = (0x250AC0, 0x250EC0, 0x2512C0, 0x2516C0)
    mac_keys_first_words: int = 0x1A41A0
    mac_keys_other_words: int = 0x1A2750
    mac_keys_first_xor: int = 0xD247337C
    mac_tail_words: tuple[int, ...] = (
        0x1A4CD0,
        0x1A2770,
        0x1A3190,
        0x1A1F50,
        0x1A2490,
        0x1A2210,
        0x1A3E60,
        0x1A29F0,
        0x1A2760,
    )
    mac_tail_source_at: int = 0x80
    mac_tail_stride: int = 0x10
    mac_sieve_words: tuple[int, ...] = (
        0x1A3E70,
        0x1A24A0,
        0x1A3760,
        0x1A3A20,
        0x1A4400,
        0x1A1990,
        0x1A16D0,
        0x1A5010,
        0x1A0990,
    )
    mac_sieve_rounds: int = 9
    mac_step_tables: tuple[int, ...] = (0x24F5C0, 0x24F1C0, 0x24EDC0, 0x24E9C0)
    mac_round_start: tuple[int, ...] = (0x25E22F28, 0x58CFF744, 0x36AC60AA, 0x2906000B)
    mac_rounds: int = 6
    mac_stage_tables: tuple[tuple[int, ...], ...] = ((0x24FAC0, 3), (0x24FEC0, 0), (0x2502C0, 1), (0x2506C0, 2))
    mac_output_hashed_at: int = 4
    # Staging table indices, byte positions, lane offsets, XOR masks, and additive constants for each round output word.
    mac_work_tables: tuple[int, ...] = (2, 3, 0, 1)
    mac_work_positions: tuple[int, ...] = (0, 3, 2, 1)
    mac_work_lanes: tuple[int, ...] = (-1, 0, 1, 2)
    mac_work_xors: tuple[tuple[int, ...], ...] = (
        (0x8F, 0xB0, 0x9B, 0xFD),
        (0x10, 0x68, 0xC7, 0x31),
        (0x66, 0xCB, 0x29, 0xCE),
        (0x46, 0x5E, 0x12, 0xCF),
    )
    mac_work_adds: tuple[int, ...] = (0x397D8245, 0x18F62871, 0xA06B8293, 0xDBC67AFB)
    mac_output_hash_xor: tuple[int, ...] = (0xEB34C2C2, 0x1D59F5DD, 0x0BA16CA6, 0x13278CA7)
    # The four words a round ends in, in their order: which staged word each is folded from, with which hashed word
    # and which constant; what the next round's four starting words each take from them, XORed and fed back; and the
    # output's four words: the word, the context row it is XORed with, and two constants.
    mac_round_word_sources: tuple[int, ...] = (3, 1, 0, 2)
    mac_feedback: tuple[tuple[int, ...], ...] = (
        (2, 0x0BA16CA6, 0xC665F28B),
        (3, 0x13278CA7, 0xCF8D9037),
        (0, 0, 0),
        (1, 0x1D59F5DD, 0x2C0A2959),
    )
    mac_output_lanes: tuple[tuple[int, ...], ...] = (
        (2, 0x70, 0x1507BED6, 0xB7E2A921),
        (1, 0x74, 0xA947BC24, 0x4367382C),
        (3, 0x78, 0xAFB8D200, 0x78FE9E63),
        (0, 0x7C, 0x4471A6D1, 0x6A81F99F),
    )
    mac_output_table: int = 0x24F9C0

    class Tables(BaseModel, frozen=True):
        """The files the tables are in."""

        tables: str = "adi_tables.bin"
        constants: str = "adi_constants.bin"

    tables: Tables = Tables()


ADI_CIPHER = ADICipherProtocol()


class AnisetteProtocol(BaseModel, frozen=True):
    """The headers that say which device a request comes from."""

    default_routing_info: str = "17106176"
    state_file: str = "provisioning.json"
    time_zone: str = "UTC"
    locale: str = "en_US"
    local_user_bytes: int = 32

    class HeaderNames(BaseModel, frozen=True):
        """The headers every request to Apple's sign-in carries, in Apple's spelling."""

        client_time: str = "X-Apple-I-Client-Time"
        machine_data: str = "X-Apple-I-MD"
        machine_data_m: str = "X-Apple-I-MD-M"
        routing_info: str = "X-Apple-I-MD-RINFO"
        local_user: str = "X-Apple-I-MD-LU"
        time_zone: str = "X-Apple-I-TimeZone"
        locale: str = "X-Apple-Locale"
        device_id: str = "X-Mme-Device-Id"

    class DeviceHeaders(BaseModel, frozen=True):
        """The headers of a provisioning request that name the device, in Apple's spelling."""

        device_id: str = "X-Mme-Device-Id"
        client_info: str = "X-MMe-Client-Info"
        local_user: str = "X-Apple-I-MD-LU"

    header_names: HeaderNames = HeaderNames()
    device_headers: DeviceHeaders = DeviceHeaders()


class ADIProvisioningProtocol(BaseModel, frozen=True):
    """The three requests that introduce a new device to Apple."""

    lookup_url: str = "https://gsa.apple.com/grandslam/GsService2/lookup"
    anonymous_ds_id: int = -2
    user_agent: str = GRAND_SLAM.user_agent
    content_type: str = "application/x-www-form-urlencoded"
    connection: str = "keep-alive"
    client_app_name: str = "Setup"
    provisioning_client_time_suffix: str = "+00:00"
    anisette_client_time_suffix: str = "Z"
    client_time_format: str = "%Y-%m-%dT%H:%M:%S"

    class Keys(BaseModel, frozen=True):
        """The keys of the requests and answers, in Apple's spelling."""

        urls: str = "urls"
        header: str = "Header"
        request: str = "Request"
        cpim: str = "cpim"
        spim: str = "spim"
        ptm: str = "ptm"
        tk: str = "tk"

    class Bag(BaseModel, frozen=True):
        """What Apple calls the two addresses."""

        start: str = "midStartProvisioning"
        finish: str = "midFinishProvisioning"

    class HeaderNames(BaseModel, frozen=True):
        """The headers only a provisioning request carries."""

        client_app_name: str = "X-Apple-Client-App-Name"
        client_time: str = "X-Apple-I-Client-Time"

    keys: Keys = Keys()
    bag: Bag = Bag()
    header_names: HeaderNames = HeaderNames()


ANISETTE = AnisetteProtocol()
ADI = ADIProvisioningProtocol()
