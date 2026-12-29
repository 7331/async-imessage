from enum import IntEnum, StrEnum


class ReceiptKind(IntEnum):
    DELIVERED = 101
    READ = 102


class EncryptionMode(StrEnum):
    PAIR_TETRA = "pair-tetra"
    TETRA = "tetra"
    PAIR = "pair"


class TetraVersion(IntEnum):
    IOS_18 = 12
    V14 = 14
    MACOS_26 = 15
