from enum import IntEnum


class CourierCommand(IntEnum):
    """First byte of every packet on the push connection."""

    CONNECT = 0x07
    CONNECT_ACK = 0x08
    FILTER_TOPICS = 0x09
    MESSAGE = 0x0A
    ACK = 0x0B
    KEEPALIVE = 0x0C
    KEEPALIVE_ACK = 0x0D
    SET_STATE = 0x14


class ConnectField(IntEnum):
    """Fields of the `0x07` Connect packet we send."""

    TOKEN = 1
    STATE = 2
    FLAGS = 5
    PROTOCOL_VERSION = 16


class ConnectAckField(IntEnum):
    """Fields of Apple's answer to Connect."""

    STATUS = 1
    TOKEN = 3


class SetStateField(IntEnum):
    """Fields of the `0x14` SetState packet we send after connecting."""

    STATE = 1
    MAXIMUM = 2


class FilterTopicsField(IntEnum):
    """Fields of the `0x09` FilterTopics packet we send after connecting."""

    TOKEN = 1
    TOPIC_HASH = 2


class NotificationField(IntEnum):
    """Fields of a `0x0A` SendMessage, ours and Apple's."""

    TOPIC_HASH = 1
    DESTINATION_TOKEN = 2
    PAYLOAD = 3
    MESSAGE_ID = 4


class AckField(IntEnum):
    """Fields of a `0x0B` ack, Apple's to our packets and ours to its notifications."""

    TOKEN = 1
    MESSAGE_ID = 4
    STATUS = 8


class MadridCommand(IntEnum):
    """The `c` field of an iMessage envelope."""

    ID_QUERY = 96
    ID_QUERY_REPLY = 97
    MESSAGE = 100
    DELIVERED = 101
    READ = 102
    PLAYED = 103
    SAVED = 104
    EDIT_OR_UNSEND = 118
    DELIVERY_ERROR = 120
    KEY_MISMATCH = 130
    SEND_CONFIRM = 255
