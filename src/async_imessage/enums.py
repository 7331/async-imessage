from enum import IntEnum, StrEnum


class ReceiptKind(IntEnum):
    """What a receipt says about a message, in both directions."""

    DELIVERED = 101
    READ = 102


class EncryptionMode(StrEnum):
    """The `E` field: how a payload was sealed."""

    PAIR_TETRA = "pair-tetra"
    TETRA = "tetra"
    PAIR = "pair"


class UnsupportedReason(StrEnum):
    """Why we pass on what Apple delivered without opening it."""

    UNHANDLED_COMMAND = "unhandled_command"
    OLDER_ENCRYPTION = "older_encryption"
    EDIT_OR_UNSEND = "edit_or_unsend"
    NOT_A_TEXT_MESSAGE = "not_a_text_message"
    OTHER_TOPIC = "other_topic"
    COULD_NOT_PROCESS = "could_not_process"


class TetraVersion(IntEnum):
    """PQ3 protocol versions Apple devices advertise in their prekey signature."""

    IOS_18 = 13
    V14 = 14
    MACOS_26 = 15
