from enum import IntEnum, StrEnum


class SRPPasswordProtocol(StrEnum):
    S2K = "s2k"
    S2K_FO = "s2k_fo"


class GrandSlamErrorCode(IntEnum):
    WRONG_TWO_FACTOR_CODE = -21669


class TwoFactorAction(StrEnum):
    TRUSTED_DEVICE = "trustedDeviceSecondaryAuth"
    SECONDARY = "secondaryAuth"
