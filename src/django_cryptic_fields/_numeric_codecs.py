"""Encode versioned typed numeric payloads inside authenticated field envelopes."""

from __future__ import annotations

import math
import struct
from decimal import MAX_EMAX, MIN_ETINY, Decimal, InvalidOperation

from .errors import InvalidCiphertextError

_INTEGER_V1 = {
    16: b"DCF-field:int16\x01",
    32: b"DCF-field:int32\x01",
    64: b"DCF-field:int64\x01",
}
_FLOAT_V1 = b"DCF-field:float64\x01"
_DECIMAL_V1 = b"DCF-field:decimal\x01"
# Decimal body: sign byte, signed 64-bit exponent, then ASCII coefficient digits.
_DECIMAL_FIXED_SIZE = len(_DECIMAL_V1) + 9
_INVALID_PAYLOAD = "Invalid DCF numeric field ciphertext."
_BYTE_LIMIT = "Numeric value exceeds DCF field byte limit."


def encode_integer(value: object, width: int, limit: int) -> bytes:
    if type(value) is not int:
        raise TypeError("DCF encrypted integer fields require an int.")
    bound = 1 << (width - 1)
    if not -bound <= value < bound:
        raise ValueError("Integer is outside the DCF field range.")
    marker = _INTEGER_V1[width]
    size = width // 8
    if len(marker) + size > limit:
        raise ValueError(_BYTE_LIMIT)
    return marker + value.to_bytes(size, "big", signed=True)


def decode_integer(payload: bytes, width: int) -> int:
    marker = _INTEGER_V1[width]
    if len(payload) != len(marker) + width // 8 or not payload.startswith(marker):
        raise InvalidCiphertextError(_INVALID_PAYLOAD)
    return int.from_bytes(payload[len(marker) :], "big", signed=True)


def encode_float(value: object, limit: int) -> bytes:
    if type(value) is not float:
        raise TypeError("DCF encrypted float fields require a float.")
    if not math.isfinite(value):
        raise ValueError("DCF encrypted floats must be finite.")
    if len(_FLOAT_V1) + 8 > limit:
        raise ValueError(_BYTE_LIMIT)
    return _FLOAT_V1 + struct.pack(">d", value)


def decode_float(payload: bytes) -> float:
    if len(payload) == len(_FLOAT_V1) + 8 and payload.startswith(_FLOAT_V1):
        (value,) = struct.unpack_from(">d", payload, len(_FLOAT_V1))
        if math.isfinite(value):
            return value
    raise InvalidCiphertextError(_INVALID_PAYLOAD)


def _fits_decimal(
    digits: int, exponent: int, zero: bool, max_digits: int, decimal_places: int
) -> bool:
    # Same digit accounting as Django's DecimalValidator, without passing the
    # value to a validator exception. A positive exponent adds whole digits
    # only for nonzero coefficients; a negative one may add fractional zeros.
    if not MIN_ETINY <= exponent <= MAX_EMAX - digits + 1:
        return False
    if exponent >= 0:
        digits += 0 if zero else exponent
        decimals = 0
    else:
        decimals = -exponent
        digits = max(digits, decimals)
    return (
        digits <= max_digits
        and decimals <= decimal_places
        and digits - decimals <= max_digits - decimal_places
    )


def encode_decimal(value: object, max_digits: int, decimal_places: int, limit: int) -> bytes:
    if type(value) is not Decimal:
        raise TypeError("DCF encrypted decimal fields require a Decimal.")
    if not value.is_finite():
        raise ValueError("DCF encrypted decimals must be finite.")
    budget = limit - _DECIMAL_FIXED_SIZE
    if budget < 1:
        raise ValueError(_BYTE_LIMIT)
    # as_tuple() is exact and context-independent. Bound the binary payload
    # before building it; the already materialized Decimal owns its coefficient.
    sign, digits, exponent = value.as_tuple()
    if not isinstance(exponent, int) or not _fits_decimal(
        len(digits), exponent, digits == (0,), max_digits, decimal_places
    ):
        raise ValueError("Decimal exceeds DCF field precision or scale.")
    if len(digits) > budget:
        raise ValueError(_BYTE_LIMIT)
    return (
        _DECIMAL_V1
        + bytes((sign,))
        + exponent.to_bytes(8, "big", signed=True)
        + bytes(digit + 48 for digit in digits)
    )


def decode_decimal(payload: bytes, max_digits: int, decimal_places: int) -> Decimal:
    size = len(payload) - _DECIMAL_FIXED_SIZE
    if 1 <= size <= max_digits and payload.startswith(_DECIMAL_V1):
        sign = payload[len(_DECIMAL_V1)]
        exponent = int.from_bytes(
            payload[len(_DECIMAL_V1) + 1 : _DECIMAL_FIXED_SIZE], "big", signed=True
        )
        leading_zero = payload[_DECIMAL_FIXED_SIZE] == 48
        if (
            sign in (0, 1)
            and (not leading_zero or size == 1)
            and _fits_decimal(size, exponent, leading_zero, max_digits, decimal_places)
        ):
            digits = payload[_DECIMAL_FIXED_SIZE:]
            if digits.isdigit():
                # This exact form preserves the tuple while avoiding an
                # intermediate Python tuple with one entry per stored digit.
                prefix = "-" if sign else ""
                try:
                    value = Decimal(f"{prefix}{digits.decode('ascii')}e{exponent}")
                    if value.is_finite():
                        return value
                except InvalidOperation:
                    pass
    raise InvalidCiphertextError(_INVALID_PAYLOAD)
