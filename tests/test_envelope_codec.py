"""Private v1 framing contract; literal wire fixtures independent of the codec."""

import unittest
from dataclasses import FrozenInstanceError, replace
from typing import Any, cast

from django_cryptic_fields import AESGCMBackend, EnvelopeBackend, EnvelopeLimits, KeyringSnapshot
from django_cryptic_fields._envelope_codec import (
    EnvelopeSuite,
    RouteIdentity,
    _authenticated_payload_offset,
    encode_header,
    encode_inner,
    split_envelope,
)
from django_cryptic_fields.errors import ConfigurationError, InvalidCiphertextError

# format=1, suite=2, logical version=0x01020304, key_id="Key-1".
HEADER = bytes.fromhex("44 43 46 01 02 01 02 03 04 05 4b 65 79 2d 31")
PREFIX = b"DCF-inner\x01\x08Invoices\x08field.v2" + HEADER
ROUTE = RouteIdentity(EnvelopeSuite.AES_256_GCM, "Key-1", 0x01020304)
PLAIN = b"\x00\xff\n\x00"


def payload_offset(
    frame: bytes, route: RouteIdentity = ROUTE, policy: str = "Invoices", purpose: str = "field.v2"
) -> int:
    return _authenticated_payload_offset(
        frame, route, policy_id=policy, purpose=purpose, max_plaintext_bytes=4
    )


class HeaderContractTests(unittest.TestCase):
    def test_external_header_byte_vectors_in_both_directions(self):
        for suite, tag in [
            (EnvelopeSuite.FERNET, 1),
            (EnvelopeSuite.AES_256_GCM, 2),
            (EnvelopeSuite.VAULT_TRANSIT, 4),
            (EnvelopeSuite.XCHACHA20_POLY1305, 5),
            (EnvelopeSuite.RSA_OAEP_256_AES_256_GCM, 6),
            (EnvelopeSuite.MLKEM1024_HPKE_AES_256_GCM, 7),
        ]:
            with self.subTest(suite=suite):
                route = RouteIdentity(suite, "Key-1", 0x01020304)
                header = HEADER[:4] + bytes((tag,)) + HEADER[5:]
                # Implied route only; this deliberately is not native backend ciphertext.
                body = b"vault:v19:\xff\x00"
                wire = header + body
                self.assertEqual(encode_header(route), header)
                self.assertEqual(split_envelope(wire, max_token_bytes=len(wire)), (route, body))

    def test_maximum_id_and_logical_version(self):
        key = "aB" + "._-01" * 12 + "Z"
        header = b"DCF\x01\x04\xff\xff\xff\xff\x3f" + key.encode("ascii")
        route = RouteIdentity(EnvelopeSuite.VAULT_TRANSIT, key, 0xFFFFFFFF)
        self.assertEqual(encode_header(route), header)
        self.assertEqual(split_envelope(header + b"\x00", max_token_bytes=74), (route, b"\x00"))

    def test_framing_is_strict_without_raw_format_fallback(self):
        malformed = [
            b"vault:v1:ignored",
            b"gAAAAABraw",
            b"\x00" + HEADER[1:] + b"x",
            HEADER[:3] + b"\x02" + HEADER[4:] + b"x",
            HEADER[:5] + bytes(4) + HEADER[9:] + b"x",
            HEADER[:9] + b"\x00x",  # empty key id
            HEADER[:9] + b"\x40" + b"k" * 64 + b"x",  # key id too long, even with full bytes
            HEADER[:9] + b"\x3fxy",  # truncated declared key
        ]
        for data in malformed + [HEADER[:end] for end in range(len(HEADER) + 1)]:
            with self.subTest(data=data), self.assertRaises(InvalidCiphertextError):
                split_envelope(data, max_token_bytes=512)
        for tag in set(range(256)) - {1, 2, 4, 5, 6, 7}:  # includes the reserved suite
            with self.subTest(tag=tag), self.assertRaises(InvalidCiphertextError):
                split_envelope(HEADER[:4] + bytes((tag,)) + HEADER[5:] + b"x", max_token_bytes=512)

    def test_rejects_noncanonical_key_bytes_without_leaking_payload(self):
        for key in [b"\xff", b"\x00", b"9ab", b"_ab", b"k/key", b"k\n", b"k\x00", b"k key"]:
            token = HEADER[:9] + bytes((len(key),)) + key + b"never-print-secret"
            with self.subTest(key=key), self.assertRaises(InvalidCiphertextError) as failed:
                split_envelope(token, max_token_bytes=128)
            self.assertEqual(str(failed.exception), "Invalid DCF envelope.")
            self.assertIsNone(failed.exception.__context__)

    def test_limit_covers_header_and_body_unchanged(self):
        wire = HEADER + b"x"
        self.assertEqual(split_envelope(wire, max_token_bytes=len(wire)), (ROUTE, b"x"))
        for cap in (len(wire) - 1, len(HEADER) - 1, 0):
            with self.subTest(cap=cap), self.assertRaises(InvalidCiphertextError):
                split_envelope(wire, max_token_bytes=cap)


class InnerContractTests(unittest.TestCase):
    def test_encoder_matches_literal_external_frame_and_reader_accepts_it(self):
        for plain in [b"", PLAIN]:
            frame = PREFIX + plain
            with self.subTest(plain=plain):
                self.assertEqual(
                    encode_inner(
                        plain,
                        ROUTE,
                        policy_id="Invoices",
                        purpose="field.v2",
                        max_plaintext_bytes=len(plain),
                    ),
                    frame,
                )
                self.assertEqual(
                    _authenticated_payload_offset(
                        frame,
                        ROUTE,
                        policy_id="Invoices",
                        purpose="field.v2",
                        max_plaintext_bytes=len(plain),
                    ),
                    len(PREFIX),
                )

    def test_public_reader_returns_payload_of_external_frame_at_exact_budget(self):
        native = AESGCMBackend(bytes(range(32)))
        record = HEADER + native.encrypt(PREFIX + PLAIN)
        reader = EnvelopeBackend(
            keyring=KeyringSnapshot(active=ROUTE, routes={ROUTE: "local"}),
            backends={"local": native},
            policy_id="Invoices",
            purpose="field.v2",
            limits=EnvelopeLimits(max_plaintext_bytes=len(PLAIN), max_token_bytes=len(record)),
        )
        self.assertEqual(reader.decrypt(record), PLAIN)

    def test_one_change_to_domain_or_routing_identity_is_rejected(self):
        frame = PREFIX + PLAIN
        for route, policy, purpose in [
            (ROUTE, "invoices", "field.v2"),
            (ROUTE, "Invoices", "field.v1"),
            (replace(ROUTE, key_id="Key-2"), "Invoices", "field.v2"),
            (replace(ROUTE, version=ROUTE.version + 1), "Invoices", "field.v2"),
            (replace(ROUTE, suite=EnvelopeSuite.FERNET), "Invoices", "field.v2"),
            (replace(ROUTE, suite=EnvelopeSuite.XCHACHA20_POLY1305), "Invoices", "field.v2"),
        ]:
            with (
                self.subTest(route=route, policy=policy, purpose=purpose),
                self.assertRaises(InvalidCiphertextError),
            ):
                payload_offset(frame, route, policy, purpose)

    def test_policy_and_purpose_boundaries_cannot_be_shifted(self):
        # Both combinations concatenate to "abc"; lengths prevent that ambiguity.
        frame = b"DCF-inner\x01\x01a\x02bc" + HEADER
        self.assertEqual(payload_offset(frame, ROUTE, "a", "bc"), len(frame))
        with self.assertRaises(InvalidCiphertextError):
            payload_offset(frame, ROUTE, "ab", "c")

    def test_wrong_magic_version_and_truncated_prefix_rejected(self):
        for frame in [b"d" + PREFIX[1:], PREFIX[:9] + b"\x02" + PREFIX[10:], HEADER + PLAIN]:
            with self.subTest(frame=frame), self.assertRaises(InvalidCiphertextError):
                payload_offset(frame)
        for size in range(len(PREFIX)):
            with self.subTest(size=size), self.assertRaises(InvalidCiphertextError):
                payload_offset(PREFIX[:size])

    def test_input_and_recovered_plaintext_limits_are_not_frame_limits(self):
        for cap in (len(PLAIN) - 1, 0):
            with self.subTest(cap=cap):
                with self.assertRaises(ValueError):
                    encode_inner(
                        PLAIN,
                        ROUTE,
                        policy_id="Invoices",
                        purpose="field.v2",
                        max_plaintext_bytes=cap,
                    )
                with self.assertRaises(InvalidCiphertextError):
                    _authenticated_payload_offset(
                        PREFIX + PLAIN,
                        ROUTE,
                        policy_id="Invoices",
                        purpose="field.v2",
                        max_plaintext_bytes=cap,
                    )

    def test_maximum_context_identifiers_do_not_consume_plaintext_budget(self):
        policy, purpose = "A" * 63, "Z" * 63
        frame = b"DCF-inner\x01\x3f" + policy.encode() + b"\x3f" + purpose.encode() + HEADER + PLAIN
        self.assertEqual(payload_offset(frame, ROUTE, policy, purpose), len(frame) - len(PLAIN))
        self.assertEqual(
            encode_inner(PLAIN, ROUTE, policy_id=policy, purpose=purpose, max_plaintext_bytes=4),
            frame,
        )


class ConfigurationContractTests(unittest.TestCase):
    def test_route_configuration_strict_types_range_grammar_and_immutability(self):
        class Text(str):
            pass

        class Number(int):
            pass

        wrong_versions: list[Any] = [False, True, 0, -1, 2**32, 1.0, Number(1)]
        for version in wrong_versions:
            with self.subTest(version=version), self.assertRaises(ConfigurationError):
                RouteIdentity(EnvelopeSuite.FERNET, "k", version)
        wrong_suites: list[Any] = [None, 1, 2, 3, 4, 5, 6, 7, "FERNET"]
        for suite in wrong_suites:
            with self.subTest(suite=suite), self.assertRaises(ConfigurationError):
                RouteIdentity(suite, "k", 1)
        wrong_names: list[Any] = [
            None,
            b"k",
            "",
            "_ab",
            "1abc",
            "Secret/key",
            "a" * 64,
            "a\x00",
            "x\n",
            "аbc",
            Text("k"),
        ]
        for name in wrong_names:
            with self.subTest(name=name), self.assertRaises(ConfigurationError) as failed:
                RouteIdentity(EnvelopeSuite.FERNET, name, 1)
            self.assertEqual(str(failed.exception), "Invalid DCF route configuration.")
            with self.assertRaises(ConfigurationError):
                encode_inner(b"", ROUTE, policy_id=name, purpose="ok", max_plaintext_bytes=0)
            with self.assertRaises(ConfigurationError):
                _authenticated_payload_offset(
                    PREFIX, ROUTE, policy_id="ok", purpose=name, max_plaintext_bytes=0
                )
        with self.assertRaises(FrozenInstanceError):
            cast(Any, ROUTE).version = 1
        bad_route: Any = (EnvelopeSuite.FERNET, "k", 1)
        with self.assertRaises(ConfigurationError):
            encode_header(bad_route)

    def test_limits_and_bytes_do_not_accept_implicit_coercions(self):
        bad_limits: list[Any] = [-1, True, False, 4.0, "4", None]
        for limit in bad_limits:
            with self.subTest(limit=limit):
                with self.assertRaises(ConfigurationError):
                    split_envelope(HEADER + b"x", max_token_bytes=limit)
                with self.assertRaises(ConfigurationError):
                    encode_inner(b"", ROUTE, policy_id="p", purpose="a", max_plaintext_bytes=limit)
                with self.assertRaises(ConfigurationError):
                    _authenticated_payload_offset(
                        PREFIX, ROUTE, policy_id="p", purpose="a", max_plaintext_bytes=limit
                    )

        class Bytes(bytes):
            pass

        not_bytes: list[Any] = [bytearray(b"x"), memoryview(b"x"), "x", Bytes(b"x"), None]
        for value in not_bytes:
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    split_envelope(value, max_token_bytes=10)
                with self.assertRaises(TypeError):
                    encode_inner(value, ROUTE, policy_id="p", purpose="a", max_plaintext_bytes=4)
                with self.assertRaises(TypeError):
                    _authenticated_payload_offset(
                        value, ROUTE, policy_id="p", purpose="a", max_plaintext_bytes=4
                    )
