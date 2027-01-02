"""Frozen authenticated numeric payload vectors, independent of ORM storage."""

import math
import unittest
from decimal import Decimal, localcontext

from django_cryptic_fields._numeric_codecs import (
    decode_decimal,
    decode_float,
    decode_integer,
    encode_decimal,
    encode_float,
    encode_integer,
)
from django_cryptic_fields.errors import InvalidCiphertextError


class NumericFieldCodecTests(unittest.TestCase):
    def test_integer_wire_vectors_and_range_boundaries(self):
        for width, minimum, maximum, low_payload, high_payload in (
            (16, -32768, 32767, b"DCF-field:int16\x01\x80\x00", b"DCF-field:int16\x01\x7f\xff"),
            (
                32,
                -2147483648,
                2147483647,
                b"DCF-field:int32\x01\x80\x00\x00\x00",
                b"DCF-field:int32\x01\x7f\xff\xff\xff",
            ),
            (
                64,
                -9223372036854775808,
                9223372036854775807,
                b"DCF-field:int64\x01\x80\x00\x00\x00\x00\x00\x00\x00",
                b"DCF-field:int64\x01\x7f\xff\xff\xff\xff\xff\xff\xff",
            ),
        ):
            with self.subTest(width=width):
                for value, payload in ((minimum, low_payload), (maximum, high_payload)):
                    self.assertEqual(encode_integer(value, width, len(payload)), payload)
                    self.assertEqual(decode_integer(payload, width), value)
                for value in (minimum - 1, maximum + 1):
                    with self.assertRaises(ValueError):
                        encode_integer(value, width, 64)

    def test_integer_rejects_bool_and_stored_type_version_length_mismatch(self):
        with self.assertRaises(TypeError):
            encode_integer(True, 16, 64)
        for payload in (
            b"DCF-field:int16\x02\x00\x01",
            b"DCF-field:int32\x01\x00\x01",
            b"DCF-field:int16\x01\x00",
            b"DCF-field:int16\x01\x00\x01\x00",
        ):
            with self.assertRaises(InvalidCiphertextError):
                decode_integer(payload, 16)

    def test_binary64_wire_vectors_distinguish_signed_zero_and_keep_subnormals(self):
        for value, payload in (
            (0.0, b"DCF-field:float64\x01" + bytes.fromhex("0000000000000000")),
            (-0.0, b"DCF-field:float64\x01" + bytes.fromhex("8000000000000000")),
            (0.5, b"DCF-field:float64\x01" + bytes.fromhex("3fe0000000000000")),
            (
                float.fromhex("0x0.0000000000001p-1022"),
                b"DCF-field:float64\x01" + bytes.fromhex("0000000000000001"),
            ),
        ):
            self.assertEqual(encode_float(value, len(payload)), payload)
            decoded = decode_float(payload)
            assert type(decoded) is float
            self.assertEqual(decoded.hex(), value.hex())

    def test_float_has_no_cast_or_nonfinite_representation(self):
        with self.assertRaises(TypeError):
            encode_float(1, 64)
        for value in (math.inf, -math.inf, math.nan):
            with self.assertRaises(ValueError):
                encode_float(value, 64)
        for body in ("7ff0000000000000", "fff0000000000000", "7ff8000000000001", "3fe0"):
            with self.assertRaises(InvalidCiphertextError):
                decode_float(b"DCF-field:float64\x01" + bytes.fromhex(body))

    def test_decimal_wire_vectors_preserve_exact_tuple_in_any_arithmetic_context(self):
        with localcontext() as context:
            context.prec = context.Emax = 1
            context.Emin = -1
            context.capitals = 0
            for value, payload in (
                (Decimal("-0.00"), b"DCF-field:decimal\x01\x01" + b"\xff" * 7 + b"\xfe0"),
                (Decimal("12.340"), b"DCF-field:decimal\x01\x00" + b"\xff" * 7 + b"\xfd12340"),
                (Decimal("1E+2"), b"DCF-field:decimal\x01\x00" + b"\x00" * 7 + b"\x021"),
                (Decimal("-0E+4"), b"DCF-field:decimal\x01\x01" + b"\x00" * 7 + b"\x040"),
                (Decimal("0.001"), b"DCF-field:decimal\x01\x00" + b"\xff" * 7 + b"\xfd1"),
            ):
                self.assertEqual(encode_decimal(value, 6, 3, len(payload)), payload)
                self.assertEqual(decode_decimal(payload, 6, 3).as_tuple(), value.as_tuple())

    def test_decimal_applies_whole_digit_and_exact_scale_limits_on_both_paths(self):
        for value in (
            Decimal("1E+2"),
            Decimal("12.345"),
            Decimal("100.01"),
            Decimal("0.010"),
            Decimal("0.00001"),
        ):
            # These are canonical representations, but not within (4, 2).
            payload = encode_decimal(value, 10, 5, 64)
            with self.assertRaises(ValueError):
                encode_decimal(value, 4, 2, 64)
            with self.assertRaises(InvalidCiphertextError):
                decode_decimal(payload, 4, 2)
        for value in (Decimal("99.99"), Decimal("-0.00"), Decimal("0.01")):
            payload = encode_decimal(value, 4, 2, 64)
            self.assertEqual(decode_decimal(payload, 4, 2).as_tuple(), value.as_tuple())
        with self.assertRaises(TypeError):
            encode_decimal(1.0, 4, 2, 64)
        for value in (Decimal("NaN"), Decimal("sNaN"), Decimal("Infinity")):
            with self.assertRaises(ValueError):
                encode_decimal(value, 4, 2, 64)

    def test_decimal_rejects_noncanonical_stored_data_without_leaking_it(self):
        for payload in (
            b"DCF-field:decimal\x01\x02" + bytes(8) + b"1",
            b"DCF-field:decimal\x02\x00" + bytes(8) + b"1",
            b"DCF-field:decimal\x01\x00" + bytes(8),
            b"DCF-field:decimal\x01\x00" + bytes(8) + b"01",
            b"DCF-field:decimal\x01\x00" + bytes(8) + b"secr",
            b"DCF-field:decimal\x01\x00\x7f" + b"\xff" * 7 + b"0",
        ):
            with self.assertRaises(InvalidCiphertextError) as error:
                decode_decimal(payload, 5, 2)
            self.assertNotIn("secr", str(error.exception))
            self.assertIsNone(error.exception.__cause__)
            self.assertIsNone(error.exception.__context__)

    def test_byte_budget_includes_the_discriminator_and_version(self):
        with self.assertRaises(ValueError):
            encode_integer(0, 16, len(b"DCF-field:int16\x01") + 1)
        with self.assertRaises(ValueError):
            encode_float(0.0, len(b"DCF-field:float64\x01") + 7)
        with self.assertRaises(ValueError):
            encode_decimal(Decimal("1.2"), 4, 2, len(b"DCF-field:decimal\x01") + 10)
