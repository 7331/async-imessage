from enum import IntEnum


class CourierCommand(IntEnum):
    CONNECT = 0x07
    CONNECT_ACK = 0x08
    FILTER_TOPICS = 0x09
    MESSAGE = 0x0A
    ACK = 0x0B
    KEEPALIVE = 0x0C
    KEEPALIVE_ACK = 0x0D
    SET_STATE = 0x14


class ConnectField(IntEnum):
    TOKEN = 1
    STATE = 2
    FLAGS = 5
    PROTOCOL_VERSION = 16


class ConnectAckField(IntEnum):
    STATUS = 1
    TOKEN = 3


class NotificationField(IntEnum):
    TOPIC_HASH = 1
    DESTINATION_TOKEN = 2
    PAYLOAD = 3
    MESSAGE_ID = 4


class AckField(IntEnum):
    TOKEN = 1
    MESSAGE_ID = 4
    STATUS = 8


class MadridCommand(IntEnum):
    ID_QUERY = 96
    ID_QUERY_REPLY = 97
    MESSAGE = 100
    DELIVERED = 101
    READ = 102
    PLAYED = 103
    SAVED = 104
