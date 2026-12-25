class IMessageError(Exception):
    """The base of our own errors. A web request that fails stays an `httpx.HTTPError`."""


class CourierError(IMessageError):
    """The push connection broke or Apple did not accept it. Reconnect."""


class ProtocolError(IMessageError):
    """Apple or your signer sent something we can't read, said no, or a file in the state folder is broken."""


class AnswerTimeoutError(ProtocolError):
    """Apple did not answer in time, so what we asked may or may not have happened."""


class EncryptionError(IMessageError):
    """A message failed to verify or decrypt, or our own keys can't do what's asked."""


class UnsupportedDeviceError(IMessageError):
    """A device can't do PQ3, so we won't message it."""
