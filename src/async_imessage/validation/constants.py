from enum import IntEnum

from pydantic import BaseModel


class SignatureOpcode(IntEnum):
    """Bytecode opcodes for the Absinthe signer's inner state-machine program."""

    LOAD_STATE = 0
    COPY_REGISTER = 1
    XOR_IMMEDIATE = 2
    XOR_STATE = 3
    XOR_REGISTER = 4
    ADD_IMMEDIATE = 5
    AND_IMMEDIATE = 6
    LOAD_LOW_BYTE = 7
    SPREAD_BYTE = 8
    SPREAD_PAIRS = 9
    SPREAD_WORDS = 10
    COPY_VECTOR = 11
    LOAD_CONSTANTS = 12
    LANE_WITH_VECTOR = 13
    LANE_WITH_CONSTANTS = 18
    STORE = 23
    STORE_AT_REGISTER = 24
    JUMP = 25
    OPERATION_COUNT = 26


class NACWordRows(BaseModel, frozen=True):
    """Offsets into the key map, body, state, and tables for one half of the 16 key-map words."""

    map_at: int
    body_at: int
    words_at: int
    longs_at: int
    mix_table_at: int


class NACHardware(BaseModel, frozen=True):
    """A real Mac, as its own system describes it. Apple keeps some values a second time in an encrypted form."""

    product_name: str
    mac_address: bytes
    platform_serial: str
    platform_uuid: str
    root_disk_uuid: str
    board_id: str
    rom: bytes
    main_logic_board: str
    serial_number_encrypted: bytes
    platform_uuid_encrypted: bytes
    root_disk_uuid_encrypted: bytes
    rom_encrypted: bytes
    main_logic_board_encrypted: bytes


class NACProtocol(BaseModel, frozen=True):
    """Apple's Network Access Credential (NAC), the Absinthe stamp: what `IMDAppleServices` makes for the registration's
    `validation-data`. The ciphers live in `validation/cipher.py`; here are their tables, at the offsets the binary
    keeps them, and every round constant."""

    block_bytes: int = 16
    key_bytes: int = 16
    key_schedule_words: int = 44
    # The signature is over a 576-byte validation body, from sixteen random bytes and a blob that is a multiple
    # of sixteen bytes, at most the 1512 the signer stages.
    validation_body_bytes: int = 576
    random_bytes: int = 16
    signature_bytes: int = 16
    blob_alignment: int = 16
    blob_maximum_bytes: int = 0x1BE8 - 0x1600
    # The signer takes one to 380 bytes of hardware data, whitened with as many random bytes up to 384.
    hardware_maximum_bytes: int = 0x17C
    scrambled_bytes: int = 384
    scrambled_length_prefix_bytes: int = 4
    scramble_group_bytes: int = 128
    scramble_half_bytes: int = 64
    scramble_rounds: int = 7

    certificate_url: str = "http://static.ess.apple.com/identity/validation/cert-1.0.plist"
    initialize_validation_url: str = (
        "https://identity.ess.apple.com/WebObjects/TDIdentityService.woa/wa/initializeValidation"
    )
    user_agent: str = "com.apple.identityservicesd/1.0"
    plist_content_type: str = "application/x-apple-plist"
    success_status: int = 0

    # The block cipher of the request and of the establishment: which state byte each step
    # reads, and from which word and byte each one is written.
    whitening: tuple[int, ...] = (12, 13, 14, 15, 10, 9, 11, 7, 3, 2, 5, 6, 0, 1, 8, 4)
    round_inputs: tuple[int, ...] = (12, 3, 10, 4, 15, 8, 5, 2, 14, 7, 1, 9, 0, 6, 13, 11)
    round_output_words: tuple[int, ...] = (3, 3, 3, 3, 2, 2, 2, 1, 0, 0, 1, 1, 0, 0, 2, 1)
    round_output_bytes: tuple[int, ...] = (0, 1, 2, 3, 2, 1, 3, 3, 3, 2, 1, 2, 0, 1, 0, 0)
    final_permutation: tuple[int, ...] = (12, 10, 4, 3, 15, 5, 2, 8, 14, 1, 9, 7, 0, 13, 11, 6)
    decrypt_permutation: tuple[int, ...] = (0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3)
    decrypt_round: tuple[int, ...] = (
        1,
        0,
        0,
        7,
        2,
        13,
        3,
        10,
        1,
        4,
        0,
        11,
        2,
        1,
        3,
        14,
        1,
        8,
        0,
        15,
        2,
        5,
        3,
        2,
        1,
        12,
        0,
        3,
        2,
        9,
        3,
        6,
    )
    decrypt_tables: tuple[int, ...] = (2064, 3088, 4112, 5136)
    cipher_rounds: int = 10
    cipher_lanes: int = 4
    final_round_keys_at: int = 160
    table_entries: int = 256
    long_bytes: int = 8
    long_mask: int = 0xFFFF_FFFF_FFFF_FFFF

    # The signature. The key map holds three bytes, and each says how many bytes a step
    # reads; the fold tables take an index below each of two marks.
    key_byte_long: int = 0x01
    key_byte_medium: int = 0x18
    key_byte_short: int = 0x24
    key_step_long: int = 5
    key_step_medium: int = 3
    key_step_short: int = 1
    key_map_rows: int = 16
    key_map_columns: int = 11
    key_map_first_at: int = 0x0A
    key_map_second_at: int = 0
    key_map_weight_maximum: int = 32
    key_table_bytes: int = 512
    key_table_low_mark: int = 0x1B
    key_table_high_mark: int = 0x49
    key_table_bias: int = 0x100
    key_table_offset: int = 0x64
    key_table_xor: int = 0xA4
    # The body is hashed into a chain of squarings under 2^64 - 2^32 + 1, reduced as the binary reduces it.
    chain_length: int = 13
    chain_modulus: int = 0xFFFF_FFFF_0000_0005
    chain_multiplier: int = 0x8000_0002_8000_000D
    chain_shift: int = 95
    chain_bit_mask: int = 7
    # Where each of the seventy-two word tables starts inside `sign_tables.bin`, and where each of the 128 block
    # tables starts (`BT_PTRS`, in hex).
    signature_tables: tuple[int, ...] = (
        83556,
        107108,
        56932,
        80484,
        104036,
        53860,
        77412,
        100964,
        116324,
        66148,
        89700,
        113252,
        63076,
        86628,
        110180,
        60004,
        75364,
        98916,
        122468,
        72292,
        95844,
        119396,
        69220,
        92772,
        108132,
        57956,
        81508,
        105060,
        54884,
        78436,
        101988,
        51812,
        67172,
        90724,
        114276,
        64100,
        87652,
        111204,
        61028,
        84580,
        99940,
        123492,
        73316,
        96868,
        120420,
        70244,
        93796,
        117348,
        58980,
        82532,
        106084,
        55908,
        79460,
        103012,
        52836,
        76388,
        91748,
        115300,
        65124,
        88676,
        112228,
        62052,
        85604,
        109156,
        50788,
        74340,
        97892,
        121444,
        71268,
        94820,
        118372,
        68196,
    )
    signature_table_slots: int = 8
    block_tables: tuple[int, ...] = (
        0x22B9F8,
        0x22BEF8,
        0x22C3F8,
        0x22C8F8,
        0x22CDF8,
        0x22D2F8,
        0x22D7F8,
        0x22DCF8,
        0x22E1F8,
        0x22E6F8,
        0x22EBF8,
        0x22F0F8,
        0x22F5F8,
        0x22FAF8,
        0x22FFF8,
        0x2304F8,
        0x22F9F8,
        0x22FEF8,
        0x2303F8,
        0x2308F8,
        0x227DF8,
        0x2282F8,
        0x2287F8,
        0x228CF8,
        0x2291F8,
        0x2296F8,
        0x229BF8,
        0x22A0F8,
        0x22A5F8,
        0x22AAF8,
        0x22AFF8,
        0x22B4F8,
        0x22A9F8,
        0x22AEF8,
        0x22B3F8,
        0x22B8F8,
        0x22BDF8,
        0x22C2F8,
        0x22C7F8,
        0x22CCF8,
        0x22D1F8,
        0x22D6F8,
        0x22DBF8,
        0x22E0F8,
        0x22E5F8,
        0x22EAF8,
        0x22EFF8,
        0x22F4F8,
        0x22E9F8,
        0x22EEF8,
        0x22F3F8,
        0x22F8F8,
        0x22FDF8,
        0x2302F8,
        0x2307F8,
        0x227CF8,
        0x2281F8,
        0x2286F8,
        0x228BF8,
        0x2290F8,
        0x2295F8,
        0x229AF8,
        0x229FF8,
        0x22A4F8,
        0x2299F8,
        0x229EF8,
        0x22A3F8,
        0x22A8F8,
        0x22ADF8,
        0x22B2F8,
        0x22B7F8,
        0x22BCF8,
        0x22C1F8,
        0x22C6F8,
        0x22CBF8,
        0x22D0F8,
        0x22D5F8,
        0x22DAF8,
        0x22DFF8,
        0x22E4F8,
        0x22D9F8,
        0x22DEF8,
        0x22E3F8,
        0x22E8F8,
        0x22EDF8,
        0x22F2F8,
        0x22F7F8,
        0x22FCF8,
        0x2301F8,
        0x2306F8,
        0x227BF8,
        0x2280F8,
        0x2285F8,
        0x228AF8,
        0x228FF8,
        0x2294F8,
        0x2289F8,
        0x228EF8,
        0x2293F8,
        0x2298F8,
        0x229DF8,
        0x22A2F8,
        0x22A7F8,
        0x22ACF8,
        0x22B1F8,
        0x22B6F8,
        0x22BBF8,
        0x22C0F8,
        0x22C5F8,
        0x22CAF8,
        0x22CFF8,
        0x22D4F8,
        0x22C9F8,
        0x22CEF8,
        0x22D3F8,
        0x22D8F8,
        0x22DDF8,
        0x22E2F8,
        0x22E7F8,
        0x22ECF8,
        0x22F1F8,
        0x22F6F8,
        0x22FBF8,
        0x2300F8,
        0x2305F8,
        0x227AF8,
        0x227FF8,
        0x2284F8,
    )
    block_tables_base: int = 0x2279F8
    block_tables_at: int = 9828
    block_tables_bytes: int = 40960
    block_pointers_at: int = 124516
    block_modes_at: int = 124652
    expansion_rounds: tuple[int, ...] = (0, 1, 1, 2, 2, 2, 5, 3, 3)
    chain_rows: tuple[tuple[int, ...], ...] = (
        (4, 13, 16),
        (1, 7, 11),
        (14, 14, 13),
        (11, 1, 14),
        (8, 11, 9),
        (5, 4, 0),
        (2, 10, 5),
        (15, 0, 12),
        (12, 15, 8),
        (9, 12, 3),
        (6, 2, 10),
        (3, 3, 2),
    )
    single_rows: tuple[tuple[int, ...], ...] = ((1, 0, 5, 0), (4, 13, 6, 1), (6, 10, 9, 2), (15, 7, 8, 3))
    mask_tables: tuple[int, ...] = (0xEC, 0xED, 0xEE, 0xFF)
    signature_rounds: int = 9
    first_feedback_round: int = 3
    second_feedback_round: int = 7
    last_round: int = 8
    rounds_with_blocks: int = 8
    row_count: int = 32
    record_length: int = 153
    record_bytes: int = 17
    record_fixed_index: int = 8
    feedback_row: int = 3
    staged_special_index: int = 10
    second_word_skip_one_from_row: int = 5
    second_word_skip_two_from_row: int = 13
    program_register_bytes: int = 8
    program_register_count: int = 6
    program_loop_register: int = 4
    program_loop_end: int = 0x100
    # Scratchpad memory layout for the signature state machine.
    state_bytes: int = 0x7888
    permutation_second_at: int = 0x21D8
    permutation_first_at: int = 0x1DD8
    scattered_count_at: int = 0x17E0
    key_map_at: int = 0x1BE8
    key_map_bytes: int = 176
    # The bytes of key material the body and the key map decide, written at `key_bytes_at` of the state.
    signature_key_bytes: int = 544
    key_bytes_at: int = 0x2678
    selectors_at: int = 0x25D8
    differences_at: int = 0x2668
    round_tables_at: int = 0x2898
    round_table_stride: int = 0x400
    round_table_span: int = 0x1000
    # The staging reads the round tables a span apart, and the eleventh place one of them half way in.
    staging_second_tables_at: int = 0x3898
    staging_third_tables_at: int = 0x4898
    staging_fourth_tables_at: int = 0x5898
    staging_special_tables_at: int = 0x5098
    region_at: int = 0x6F98
    p_table_selectors_at: int = 0x6FD8
    masks_at: int = 0x6FE8
    flags_at: int = 0x6FEC
    rows_at: int = 0x6FF0
    record_at: int = 0x7001
    row_feedback_at: int = 0x70AB
    p_table_at: int = 0x6898
    p_table_bytes: int = 0x700
    random_at: int = 0x15F0
    blob_at: int = 0x1600

    copied_body_words: int = 14

    # The request's cipher (`encrypt_cbc`) in `nac_init_tables.bin`: the whitening table the key goes through, the
    # byte substitution and the round constants of its key schedule, its four word tables, and its final table.
    request_whitening_at: int = 1552
    request_sbox_at: int = 15120
    request_rcon_at: int = 15376
    request_word_tables: tuple[int, ...] = (7440, 6416, 8464, 9488)
    request_final_table_at: int = 6160
    # The establishment's cipher (`decrypt_cbc`, the request's run backwards): its own byte substitution and round
    # constants, the four word tables each round key word goes through, and its final table.
    establishment_sbox_at: int = 10512
    establishment_rcon_at: int = 10768
    establishment_word_tables: tuple[tuple[int, int], ...] = ((3, 11024), (2, 14096), (0, 12048), (1, 13072))
    establishment_final_table_at: int = 1808
    # `keygen_common1`: the three 512-entry tables of the signer's tables two bytes are folded through.
    key_first_table_at: int = 1832
    key_second_table_at: int = 2344
    key_third_table_at: int = 2856
    # The chain: the four pairs of body bytes its first word is made of, each pair XORed and put in a byte.
    chain_body_positions: tuple[tuple[int, int], ...] = ((0xEA, 0xFA), (0xE4, 0xF4), (0xED, 0xFD), (0xE6, 0xF6))
    # The scatter: the two pairs of body bytes its count is made of, and the three and the two the picked byte's
    # place is multiplied and shifted by.
    scatter_count_positions: tuple[tuple[int, int], ...] = ((202, 250), (195, 243))
    scatter_pick_multiplier: int = 3
    scatter_pick_shift: int = 2
    # The divisor: the base each row's three moduli are built on, the four rows of the body its values are XORed
    # from, and what is added to the base for each of the three.
    divisor_bases: tuple[int, ...] = (0x00, 0x14, 0x28, 0x46)
    divisor_body_rows: tuple[int, ...] = (0x30, 0xE0, 0xF0, 0xC0)
    divisor_modulo_addends: tuple[int, ...] = (7, 9, 5)
    divisor_value_mask: int = 3
    # The key map: the stride its balancing walks the rows by, and the mask that keeps it inside sixteen rows.
    key_map_row_stride: int = 5
    key_map_row_mask: int = 0xF
    # The permutations: the three byte tables of the signer's tables the value table is spread through.
    permutation_tables: tuple[int, ...] = (328, 72, 584)
    # `keygen`: the table the body is mixed with, by row and by column; the two places the chunk and the skip are
    # read from; the sixteen columns a group is written in; and the mask of the column.
    key_mix_table_at: int = 4704
    key_mix_table_bytes: int = 4608
    key_chunk_at: int = 9536
    key_skip_at: int = 9554
    key_mix_row_bytes: int = 0x200
    key_group_columns: int = 16
    key_mix_column_bytes: int = 0x20
    key_mix_column_mask: int = 0xF
    key_groups: int = 9
    # The words of the body copied into the state: the table saying which block each comes from, and the one
    # saying where in the state each goes.
    body_word_source_at: int = 9312
    body_word_destination_at: int = 9424
    # The short rows' four bytes: where the first half's are read from, where the second half's, and the row both
    # XOR in, taken under a mask.
    short_first_source_at: int = 0x27B8
    short_second_source_at: int = 0x2768
    short_row_source_at: int = 0x2758
    short_row_mask: int = 0xC
    # The selectors: the bytes one group of the key spans, the two constants an index is pushed by, and the first
    # index's high bits.
    selector_group_bytes: int = 0x24
    selector_index_or: int = 0xF0
    selector_index_add: int = 0xF0
    # Register arithmetic parameters for the 16 per-round difference bytes.
    differences_count: int = 16
    differences_register_mask: int = 0xF
    differences_fourth_add: int = 0xA1
    differences_fourth_not_mask: int = 2
    differences_fourth_index_mask: int = 0x2F
    differences_first_index_xor: int = 0x231
    differences_second_register_mask: int = 6
    differences_second_register_xor: int = 2
    differences_second_add: int = 0x1D
    differences_second_index_mask: int = 0xEF
    differences_second_index_xor: int = 0x23
    differences_second_low_or: int = 0x210
    key_bytes_low_source_at: int = 0x2748
    differences_third_register_step: int = 0xB

    # The scatter once one byte per table value is written over it: the value written first and what it is
    # XORed with; how the next one follows from the index; and the two vectors: their tables, and the mask, the
    # addend and the XOR of the second's prefix.
    scatter_value_start: int = 0xB0
    scatter_value_xor: int = 0xB0
    scatter_next_mask: int = 0x60
    scatter_next_subtract_from: int = 0xA0
    scatter_next_or: int = 0x11
    scatter_vector_first_table_at: int = 125044
    scatter_vector_second_table_at: int = 125300
    scatter_vector_outer_table_at: int = 124788
    scatter_prefix_mask: int = 0xE6
    scatter_prefix_add: int = 0xD
    scatter_byte_xor: int = 0x82
    # The round tables: sixteen of 128 words; the three bytes of the state each is seeded from and the XOR on the
    # seed; where each starts in the state and in the block tables; and the counter each runs by.
    round_table_count: int = 16
    round_table_entries: int = 128
    round_seed_first_at: int = 0x2888
    round_seed_second_at: int = 0x2878
    round_seed_xor: int = 0x38
    round_table_lane_bytes: int = 0x1400
    round_table_row_bytes: int = 0x500
    round_counter_start: int = 0xA71F8A3B
    round_counter_addend: int = 0x4FD1152D
    round_word_xor: int = 0x12501000
    round_counter_step: int = 0x605DD5A6
    # The region: the table its four words pick four bytes from, by base and modulus, and the state words that
    # pick them.
    region_selectors_at: int = 840
    region_selectors_bytes: int = 992
    region_words_at: int = 0x2628
    region_selector_places: tuple[tuple[int, int], ...] = ((0x00, 0xE9), (0xF0, 0xEF), (0x1E0, 0xF1), (0x2E0, 0xFB))
    # The sixteen buffers: how a buffer's place in the tables follows from its number, the two bytes of the key
    # its seed is made from, the table's place in the block tables, and the three constants of its output.
    buffer_count: int = 16
    buffer_place_stride: int = 13
    buffer_place_mask: int = 0xF
    buffer_pre_subtract_from: int = 0x1E
    buffer_pre_mask: int = 0x16
    buffer_pre_add: int = 0x15
    buffer_first_index_xor: int = 0x2B
    buffer_second_index_at: int = 0x140
    buffer_second_index_mask: int = 0x2F
    buffer_second_index_xor: int = 0xFB
    buffer_seed_xor: int = 0x59
    buffer_table_at: int = 0x9000
    buffer_index_xor: int = 0x73
    buffer_index_add: int = 0xC5
    buffer_output_xor: int = 0x89
    # A row's value: the three constants a byte of a buffer is put through.
    row_value_index_xor: int = 0xF3
    row_value_index_add: int = 0x45
    row_value_output_xor: int = 0x89
    # The first record: where in the chain its bytes start and how far apart they are, and the XOR on each.
    first_record_chain_start: int = 3
    first_record_chain_stride: int = 7
    first_record_xor: int = 0x58
    # Round mixing schedule for the 17 input bytes: key-byte additions, row XORs, and feedback XOR flags.
    mix_rows: tuple[tuple[int, int, int, bool], ...] = (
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
    mix_feedback_row: int = 6
    mix_feedback_key_bytes: tuple[int, int] = (0x14, 0x15)
    feedback_xor: int = 0x38
    # The mixed bytes through the round's tables: for each of the round's four words, the (table slot, mixed byte)
    # lookups it is summed from, and the further lookups folded into it; the stride the four selector words of a
    # round sit at; and the record's seventeen bytes, each a byte of one of the four words, the ninth the
    # difference and the first XORed with it.
    round_word_lookups: tuple[tuple[tuple[int, int], ...], ...] = (
        ((3, 13), (2, 10)),
        ((7, 16), (6, 9)),
        ((1, 4), (0, 8), (2, 11), (3, 14)),
        ((7, 12), (6, 2)),
    )
    round_word_folds: tuple[tuple[tuple[int, int], ...], ...] = (
        ((1, 7), (0, 15)),
        ((5, 0), (4, 3)),
        (),
        ((5, 6), (4, 5)),
    )
    round_selector_stride: int = 16
    record_difference_xor_at: int = 0
    record_layout: tuple[tuple[int, int], ...] = (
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
    # The block tables of a round: how many there are, and the rows the feedback is built from and XORed into.
    block_tables_per_round: int = 16
    feedback_row_positions: tuple[int, ...] = (11, 4, 1)
    feedback_add: int = 0x64
    # The last round's answer: the four record bytes it is made from, and the XOR on the first.
    last_answer_positions: tuple[int, ...] = (12, 13, 14, 15)
    last_answer_xor: int = 0x1C
    # A round's difference: the two bytes of the expansion's record it is XORed with, the rows its expected
    # bytes are written to, and the XOR on the difference.
    record_difference_positions: tuple[int, ...] = (16, 8)
    run_rows_start: int = 17
    run_rows_bytes: int = 15
    difference_xor: int = 0x5C
    # The staging: the stride of the round tables' places, the last place read from the third table, the byte of
    # the state the special place's selector is XORed with and the one it is further read from, the two places
    # the selectors are read from, the counter's multiplier and addend, and the three XORs.
    staging_table_bytes: int = 0x100
    staging_last_table_place: int = 11
    staged_special_byte_at: int = 0x7009
    staged_special_further_at: int = 0x6FA2
    staging_selector_at: int = 9572
    staging_table_row_at: int = 9700
    staging_counter_multiplier: int = 0x4FD1152D
    staging_counter_addend: int = 0x890F6097
    staging_through_xor: int = 0x4B2270B0
    staging_outer_xor: int = 0x268D9F4F
    staged_special_spread_xor: int = 0x6DAFEFFF
    staging_byte_xor: int = 0x71
    # The final formula: where the byte a staged one is folded with is named, and the two constants of the answer.
    final_named_at: int = 4008
    final_add: int = 0xEB
    final_xor: int = 0x7F
    # The program's table selectors: the two rows of the body they are made from and the divisor.
    p_table_selector_positions: tuple[int, ...] = (0xE0, 0xF0)
    p_table_selector_divisor: int = 7
    p_table_selector_pairs: int = 8
    # The key map's cursor: the two body bytes it is XORed from.
    key_map_cursor_positions: tuple[int, ...] = (0x31, 0xC1)
    # A run's start: the three bytes of the differences its first feedback is built from, the XOR on the first,
    # the XOR on the feedback, the four bytes of the region its four constants are, and the rows its first
    # feedback goes into.
    start_difference_positions: tuple[int, ...] = (2, 11, 12)
    start_first_xor: int = 0xF2
    feedback_byte_xor: int = 0x9B
    run_constants_positions: tuple[int, ...] = (4, 5, 7, 10)
    run_feedback_rows: tuple[int, ...] = (16, 12)
    # The soup: the bytes of the region it reads, in its order, and its constants.
    final_mix_region_positions: tuple[int, ...] = (9, 8, 13, 15, 6, 1, 3, 14)
    final_mix_carry_mask: int = 0xCC
    final_mix_carry_add: int = 0x9B
    final_mix_carry_xor: int = 0x99
    final_mix_high_chain_at: int = 11
    final_mix_high_xor: int = 0x7F
    final_mix_high_add: int = 0x81
    final_mix_other_xor: int = 0xF4
    final_mix_answer_subtract_from: int = 0x80
    final_mix_chain_positions: tuple[int, ...] = (10, 7, 4)
    # The scramble's merge step: its four tables in the request's tables and the order they are read in, the
    # sixteen constants a round adds, the bytes of state it works on, and where each round reads and adds.
    merge_tables: tuple[int, ...] = (784, 1040, 528, 1296)
    merge_constants: tuple[int, ...] = (
        1,
        2,
        3,
        4,
        0x52,
        0x53,
        0x54,
        0x55,
        0xA3,
        0xA4,
        0xA5,
        0xA6,
        0xF4,
        0xF5,
        0xF6,
        0xF7,
    )
    merge_state_bytes: int = 80
    merge_prefix_bytes: int = 16
    merge_round_first_at: int = 0x37
    merge_round_second_at: int = 0x4B
    merge_round_addend: int = 0x51
    merge_state_first_at: int = 0x38
    merge_state_second_at: int = 0x4C
    merge_lookback: int = 0x19

    # The two halves of the key map's sixteen words: where each is read from and written to.
    first_word_rows: NACWordRows = NACWordRows(
        map_at=0x0A, body_at=0x1A0, words_at=0x1D98, longs_at=3368, mix_table_at=3496
    )
    second_word_rows: NACWordRows = NACWordRows(
        map_at=0x00, body_at=0x40, words_at=0x1C98, longs_at=4576, mix_table_at=4064
    )

    class Keys(BaseModel, frozen=True):
        """The keys of the two plists, in Apple's spelling."""

        certificate: str = "cert"
        status: str = "status"
        session_info_request: str = "session-info-request"
        session_info: str = "session-info"

    # The certificate blob: four bytes we skip, then each certificate behind its length.
    chain_header_bytes: int = 4
    chain_first_length_bytes: int = 2
    chain_length_bytes: int = 4

    request_header: bytes = bytes.fromhex("01084b2c91481d9b7da0")
    request_slot_bytes: int = 16
    request_field_bytes: int = 32
    request_field_prefix: bytes = b"\x02\x00\x00\x00\x01"
    hmac_key_bytes: int = 20
    hmac_algorithm: str = "sha1"

    session_info_initial_value_at: int = 1
    session_info_length_at: int = 17
    established_body_at: int = 2
    server_certificate_bytes: int = 79

    hardware_separator: bytes = b"\x00\x00\x00\x00"
    # The request's tables in `nac_init_tables.bin`: the map the field's bytes go through, and the map the
    # inner key's sealed block goes through; and the establishment's: the byte map the key goes through, the one
    # the answer goes through, and the one the opened body goes through.
    request_field_map_at: int = 15632
    request_payload_map_at: int = 15888
    establishment_key_map_at: int = 272
    establishment_answer_map_at: int = 16
    establishment_key_sbox_at: int = 16144

    stamp_version: int = 2
    blob_version: int = 5
    scrambled_marker: int = 1
    length_prefix_bytes: int = 4
    certificate_length_bytes: int = 8

    keys: Keys = Keys()

    class Tables(BaseModel, frozen=True):
        """Bundled binary table filenames for Absinthe/NAC operations."""

        request: str = "init_tables.bin"
        signature_seeds: str = "sign_tables_0.bin"
        signature: str = "sign_tables_1.bin"
        program: str = "p_program.bin"
        constants: str = "p_constants.bin"

    tables: Tables = Tables()


NAC = NACProtocol()
NAC_HARDWARE = NACHardware(
    product_name="MacBookAir8,1",
    mac_address=bytes.fromhex("a483e711471c"),
    platform_serial="C02YT1YMJK7M",
    platform_uuid="11D299A5-CF0B-544D-BAD3-7AC7A6E452D7",
    root_disk_uuid="FCDB63B5-D208-4AEE-B368-3DE952B911FF",
    board_id="Mac-827FAC58A8FDFA22",
    rom=bytes.fromhex("57d04d9dd686"),
    main_logic_board="C02923200KVKN3YAG",
    serial_number_encrypted=bytes.fromhex("737919efe5a87f17236814c89c90b0495d"),
    platform_uuid_encrypted=bytes.fromhex("8c682e3f79901fe570e9d3005aba993a79"),
    root_disk_uuid_encrypted=bytes.fromhex("56f24e0c0b2e491746425841e643e07f63"),
    rom_encrypted=bytes.fromhex("c16175da07225f337ff7a6c8b7fb9f4c1d"),
    main_logic_board_encrypted=bytes.fromhex("08aa7844e8889c160076f9dbadb3638e43"),
)
