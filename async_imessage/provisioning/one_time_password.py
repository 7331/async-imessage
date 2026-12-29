import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

AES_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
)
XTIME = tuple(((value << 1) ^ 0x1B) & 0xFF if value & 0x80 else (value << 1) & 0xFF for value in range(256))

ARX_INITIAL = (0x16A4E72B, 0x42B9AB8C, 0x95A2BD45, 0xCC9F011E, 0x460B9FE5, 0x0364E21C, 0x5E7AA279, 0x499B3B76)
ARX_ROUND_CONSTANTS = struct.unpack(
    ">64I",
    bytes.fromhex(
        "9c30d196a22b82636e359c373e2107d2f410f1b8d77383cb0a2b405c106b955e"
        "a283947126de05ef5b7ba28645585c6ddf0c6c36c8274f49381a2dee384d8820"
        "64184b60550435a06863805181267472817a6d4a9ea565a7549efd011197c7ae"
        "2396719280e7264a9e5ba9f16ec21bde93362507f44fb4677edd393a5065adc3"
        "e541ddb75a43ad1fc8338849315f11812b0fb11088dddb794063de34853047d6"
        "7eafadd078a1ec58cbed8b237a36219430ebaf3bf1020cc3cfbc832ee0b463c2"
        "5bf55d96486ad8c5f035931c44201f4d973acb6a7eb4c493e6a3b327239e0b4c"
        "ab95011f9c255289c24725744cab2477aaf994c86c7d274b20a9bf785614c7db"
    ),
)
MAC_BUFFER_PLACES = bytes.fromhex(
    "0201030307040505060601000701070202030705070601070600050207030304"
    "0205030707000501060201040705070602070701070201030604050607070300"
)
MAC_BUFFER_SHIFTS = (0x10, 0x00, 0x08, 0x18, 0x10, 0x10, 0x08, 0x08)

MAC_TABLE_KEY = bytes.fromhex("00085cf17b4a1e596f79a1e8608e746e")
MAC_TABLE_INITIAL_VALUE = bytes.fromhex("bc3c96884ca7846c3784a3da59f6e3ef")
SCATTER_INDICES = struct.unpack(
    ">384H",
    bytes.fromhex(
        "01820112006400740181011500bb0072000001530059012d00e500ae00e700a5"
        "0047008e00b4016c003d00b900f1014601070002017b00e40172006801310010"
        "015900230090003b004200f40083017001020160015d004f0087013d0025007f"
        "00fb011b0163004800da00b2010d00b3000b005f014e012b0075001800920022"
        "0179013e013b007000cb018400c500dc00d7015f0004008c00c00082009a0049"
        "00160005004501550106008b002801370054004b017e00db003f007301210140"
        "003c00c2006b00d500fc00580133002c0139009e000a00ad00d0002f00aa016f"
        "0085007700d301160138018e00a3007e00110109012500cc013a011e00ce003e"
        "0100006900ff011a00b5011f00c9012c01490120005e0108009c010301690033"
        "00be012a0031005a00c1010c016a001e0174004000ba018d0009013c00930134"
        "00c80151006300f6006e0061013600de016e00f000a20113003500bc00eb0166"
        "005b01140135007a018900a6006a006500440071002a016500a4004c006600ab"
        "017d007c00e300f7017f0086012900b100d400cf015e0132008100c3009400fa"
        "00ac018800ca00f5007900c7003000e90013014b001c001900b801450039014d"
        "018b000300cd0117007b0026000100f900c600d80152008d01190167011100e0"
        "00ec018300b6007d017c0171000f008f00a9015a0095001a005100e2016800df"
        "008400fe014c012600d1016400b0004a00150158012300370173016100d90024"
        "008a01420130005200d600a7018f00ed0067010e0147009b010f011c01040008"
        "0029003800b7002700ef009100a100ea00d20076014f011800dd001f010a00c4"
        "017500af0176012e002b005d00a00021001200f80088001b009f006d0101016d"
        "018a01860078012701440050015c005c009600a800140187002000bf014800f3"
        "0006004d0141015b00e10080002e01100105003a00890178006000e6009d001d"
        "0157012f00070156009900620056011d0180000c0143004600570098017a00f2"
        "018c00e8016b01280097003401770053010b00ee000d0055006f004300320036"
    ),
)

MAC_KEY_LINEAR_COLUMNS = (0x97, 0x57, 0x6D, 0x9F, 0xA8, 0x22, 0xB2, 0xD6)
MAC_KEY_LINEAR_MAP = bytes(
    (MAC_KEY_LINEAR_COLUMNS[0] if byte & 1 else 0)
    ^ (MAC_KEY_LINEAR_COLUMNS[1] if byte & 2 else 0)
    ^ (MAC_KEY_LINEAR_COLUMNS[2] if byte & 4 else 0)
    ^ (MAC_KEY_LINEAR_COLUMNS[3] if byte & 8 else 0)
    ^ (MAC_KEY_LINEAR_COLUMNS[4] if byte & 16 else 0)
    ^ (MAC_KEY_LINEAR_COLUMNS[5] if byte & 32 else 0)
    ^ (MAC_KEY_LINEAR_COLUMNS[6] if byte & 64 else 0)
    ^ (MAC_KEY_LINEAR_COLUMNS[7] if byte & 128 else 0)
    for byte in range(256)
)
MAC_ROUND_ZERO_MASK = bytes.fromhex("42e16949f62e5ae37be1eea67b9e559c")
MAC_ROUND_MASKS = (
    bytes.fromhex("327dc70e0ad824c5959d2be6e9cd6553"),
    bytes.fromhex("14caad7879a015c5fe3c2d9f968fd716"),
    bytes.fromhex("05d07d544b1d6b3eedc181138d454feb"),
    bytes.fromhex("5f720842eda2d28ceef4181cc959aad4"),
    bytes.fromhex("f8b283cbbfe4e5ed0995efad358c801e"),
    bytes.fromhex("2496e4d712cd901dab91961502e19047"),
    bytes.fromhex("0c6b45d4a4138effd53528b71120f6f6"),
    bytes.fromhex("97e8247d231c64bfe6cc57a214759d6e"),
    bytes.fromhex("68819c2990de9f930d823658789fb9e2"),
)
MAC_CHAIN_ROUND_MASK = bytes.fromhex("c0bf44dcfdf3dadb718566f467218936")
MAC_FINAL_ROUND_MASK = bytes.fromhex("825e2d950bdd80380a6488521cbfdcaa")
ARX_FINAL_STEP = 63
MAC_BLOCK_COUNT = 6
MAC_LAST_BLOCK = MAC_BLOCK_COUNT - 1


def rotate_right(value: int, *, bits: int) -> int:
    return ((value >> bits) | (value << (32 - bits))) & 0xFFFF_FFFF


class OneTimePasswordCipher:
    """Computes Apple's 28-byte `X-Apple-I-MD` time-windowed one-time password."""

    def hash_arx(self, message: bytes) -> tuple[int, ...]:
        # Apple's modified SHA-256 compression uses altered signs and XORs, so hashlib.sha256 cannot replace it.
        padded = message + b"\x80" + bytes((55 - len(message)) % 64) + (len(message) * 8).to_bytes(8, "big")
        state = list(ARX_INITIAL)
        output: tuple[int, ...] = ()
        for offset in range(0, len(padded), 64):
            words = list(struct.unpack_from(">16I", padded, offset))
            for index in range(16, 64):
                recent = words[index - 2]
                distant = words[index - 15]
                large = rotate_right(recent, bits=19) ^ rotate_right(recent, bits=17)
                small = (
                    (rotate_right(distant, bits=7) ^ rotate_right(distant, bits=18)) - (distant >> 3)
                ) & 0xFFFF_FFFF
                words.append((words[index - 16] + (large ^ (words[index - 7] ^ (recent >> 10)) ^ small)) & 0xFFFF_FFFF)
            (
                initial_first,
                initial_second,
                initial_third,
                initial_fourth,
                initial_fifth,
                initial_sixth,
                initial_seventh,
                initial_eighth,
            ) = state
            first, second, third, fourth, fifth, sixth, seventh, eighth = state
            first_result = 0
            second_result = 0
            for index in range(64):
                rotated = rotate_right(fourth, bits=13) ^ rotate_right(fourth, bits=2) ^ rotate_right(fourth, bits=22)
                chosen = (((((third ^ second) & fourth) ^ third) - second) * 2) & 0xFFFF_FFFF
                seventh_mixed = (
                    rotate_right(seventh, bits=25) + rotate_right(seventh, bits=6) - rotate_right(seventh, bits=11)
                ) & 0xFFFF_FFFF
                step_mix = (
                    words[index]
                    - seventh
                    + 2 * fifth
                    + 0x6F5D3D27
                    - ARX_ROUND_CONSTANTS[index]
                    + (seventh ^ sixth)
                    - (eighth ^ seventh_mixed)
                ) & 0xFFFF_FFFF
                first_result = ((chosen ^ rotated) + step_mix) & 0xFFFF_FFFF
                second_result = (step_mix + first) & 0xFFFF_FFFF
                if index == ARX_FINAL_STEP:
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
            output = (
                ((initial_fourth - first_result) & 0xFFFF_FFFF) ^ 0x34FCB82E,
                fourth ^ initial_third ^ 0x34FCB82E,
                ((initial_second - third) & 0xFFFF_FFFF) ^ 0x34FCB82E,
                second ^ initial_first ^ 0x34FCB82E,
                (((~initial_seventh - 1) - second_result) & 0xFFFF_FFFF) ^ 0x34FCB82E,
                seventh ^ initial_sixth ^ 0x34FCB82E,
                ((initial_fifth - sixth) & 0xFFFF_FFFF) ^ 0x34FCB82E,
                ((initial_eighth - fifth) & 0xFFFF_FFFF) ^ 0x34FCB82E,
            )
            state = [output[position] ^ 0xCB0347D1 for position in (3, 2, 1, 0, 6, 5, 4, 7)]
        return output

    def build_source_blocks(self, client_secret: bytes, *, generation: int) -> list[bytes]:
        first = self.hash_arx(bytes(byte ^ 0x33 for byte in client_secret))
        masked = tuple(word ^ 0x34FCB82E for word in first)
        folded_input = bytes(
            (
                ((masked[MAC_BUFFER_PLACES[2 * index]] >> MAC_BUFFER_SHIFTS[2 * (index % 4)]) + 0x2A)
                ^ (masked[MAC_BUFFER_PLACES[2 * index + 1]] >> MAC_BUFFER_SHIFTS[2 * (index % 4) + 1])
            )
            & 0xFF
            for index in range(32)
        )
        folded = self.hash_arx(folded_input * 2)
        shuffled = self.build_shuffled_message(client_secret, generation=generation, folded=folded)
        last = self.hash_arx(shuffled)
        all_words = (*first, *folded, *last)
        return [struct.pack(">4I", *all_words[4 * index : 4 * index + 4]) for index in range(MAC_BLOCK_COUNT)]

    def build_shuffled_message(self, client_secret: bytes, *, generation: int, folded: tuple[int, ...]) -> bytes:
        first_lane = (generation % 0x3B9ACF71) & 0xFFFF
        second_lane = (generation % 0x9672BB99) & 0xFFFF
        third_lane = (generation % 0x04251CD7) & 0xFFFF
        fourth_raw = (
            ((folded[4] & 0xFFFF_0000) | (((generation // 0x345D3DA7) * 0xC259) & 0xFFFF)) + generation
        ) & 0xFFFF_FFFF
        fourth_lane = (fourth_raw & 0xFFFF_0000) | ((fourth_raw & 0xFFFF) ^ 0x7777)
        start = (((client_secret[1] ^ 0x33) - 0x6D) ^ fourth_lane) & 0xFFFF_FFFF
        chain = ((((start ^ 0x77) * 0x44) & 0xFFFF_FFFF) ^ 0xFFFF_FF98) & 0xFFFF_FFFF
        message = bytearray(55)
        message[:8] = bytes(
            (
                (first_lane >> 8) & 0xFF,
                first_lane & 0xFF,
                (second_lane >> 8) & 0xFF,
                second_lane & 0xFF,
                (third_lane >> 8) & 0xFF,
                third_lane & 0xFF,
                (fourth_raw >> 8) & 0xFF,
                (start ^ 0x77) & 0xFF,
            )
        )
        for round_index in range(19):
            base = 8 + 5 * round_index
            first_index = 3 + 10 * round_index
            for step in range(5):
                place = (base + step) % 55
                secret_byte = client_secret[(first_index + 2 * step) % 32]
                value = ((secret_byte ^ 0x33) + (chain ^ 0xB)) & 0xFFFF_FFFF
                new_byte = (value & 0xFF) ^ message[place]
                message[place] = new_byte
                chain ^= (((value & ~0xFF) | new_byte) * 0x44) & 0xFFFF_FFFF
        return bytes(message)

    def scatter_metadata(self, metadata: bytes) -> bytes:
        decrypted = (
            Cipher(algorithms.AES128(MAC_TABLE_KEY), modes.CBC(MAC_TABLE_INITIAL_VALUE))
            .decryptor()
            .update(metadata.ljust(0x190, b"\x00"))
        )
        accumulator = sum(decrypted[at] for at in (0x122, 0x13F, 0x0E, 0x124)) & 0xFFFF_FFFF
        scatter_xor_branch = 2
        out = bytearray(0x180)
        for index, source in enumerate(SCATTER_INDICES):
            value = decrypted[source]
            if accumulator & 6 == scatter_xor_branch:
                out[index] = (accumulator ^ value) & 0xFF
                accumulator = (value + 0x12) & 0xFFFF_FFFF
                continue
            match accumulator & 7:
                case 0:
                    mixed = (value - accumulator) & 0xFFFF_FFFF
                case 1:
                    mixed = (accumulator & ~0xFF) | ((accumulator + value) & 0xFF)
                case _:
                    mixed = value
            out[index] = mixed & 0xFF
            accumulator = ((accumulator ^ mixed) + 0x12) & 0xFFFF_FFFF
        return bytes(out)

    def run_cbc_mac(self, blocks: list[bytes], *, scattered: bytes) -> bytes:
        # Scattered metadata provides 10 independent round keys rather than a standard AES-128 key schedule.
        raw_round_keys = bytes(
            left ^ right for left, right in zip(scattered[0x30:0xD0], scattered[0xE0:0x180], strict=True)
        )
        mapped_keys = raw_round_keys.translate(MAC_KEY_LINEAR_MAP)
        hashed_low = scattered[:16].translate(MAC_KEY_LINEAR_MAP)
        hashed_high = scattered[16:32]
        round_zero = bytes(left ^ right for left, right in zip(mapped_keys[:16], MAC_ROUND_ZERO_MASK, strict=True))
        middle_rounds = tuple(
            bytes(
                left ^ right for left, right in zip(mapped_keys[16 * (step + 1) : 16 * (step + 2)], mask, strict=True)
            )
            for step, mask in enumerate(MAC_ROUND_MASKS)
        )
        chain_round = bytes(left ^ right for left, right in zip(hashed_low, MAC_CHAIN_ROUND_MASK, strict=True))
        final_round = bytes(
            first ^ second ^ third ^ fourth
            for first, second, third, fourth in zip(
                hashed_low, mapped_keys[:16], hashed_high, MAC_FINAL_ROUND_MASK, strict=True
            )
        )
        state = bytes(
            first ^ second ^ third for first, second, third in zip(blocks[0], hashed_high, round_zero, strict=True)
        )
        for block_index in range(MAC_BLOCK_COUNT):
            if block_index > 0:
                state = bytes(left ^ right for left, right in zip(state, blocks[block_index], strict=True))
            for round_key in middle_rounds:
                state = self.run_aes_round(state, round_key=round_key)
            substituted = state.translate(AES_SBOX)
            last_key = chain_round if block_index < MAC_LAST_BLOCK else final_round
            state = bytes(
                substituted[4 * ((column + row) % 4) + row] ^ last_key[4 * column + row]
                for column in range(4)
                for row in range(4)
            )
        return state

    def run_aes_round(self, state: bytes, *, round_key: bytes) -> bytes:
        substituted = state.translate(AES_SBOX)
        out = bytearray(16)
        for column in range(4):
            first = substituted[4 * column]
            second = substituted[4 * ((column + 1) % 4) + 1]
            third = substituted[4 * ((column + 2) % 4) + 2]
            fourth = substituted[4 * ((column + 3) % 4) + 3]
            xor_all = first ^ second ^ third ^ fourth
            base = 4 * column
            out[base] = first ^ xor_all ^ XTIME[first ^ second] ^ round_key[base]
            out[base + 1] = second ^ xor_all ^ XTIME[second ^ third] ^ round_key[base + 1]
            out[base + 2] = third ^ xor_all ^ XTIME[third ^ fourth] ^ round_key[base + 2]
            out[base + 3] = fourth ^ xor_all ^ XTIME[fourth ^ first] ^ round_key[base + 3]
        return bytes(out)

    def build_one_time_password(
        self, metadata: bytes, *, client_secret: bytes, unix_seconds: int, period_seconds: int = 30
    ) -> bytes:
        generation = (unix_seconds // period_seconds) & 0xFFFF_FFFF
        blocks = self.build_source_blocks(client_secret, generation=generation)
        scattered = self.scatter_metadata(metadata)
        signature = self.run_cbc_mac(blocks, scattered=scattered)
        out = bytearray(28)
        out[3] = 5
        out[7] = 16
        out[8:24] = signature
        out[26:28] = (1).to_bytes(2, "big")
        return bytes(out)
