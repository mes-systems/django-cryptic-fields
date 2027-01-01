"""Installed raw wire contract. The independent fixed vector needs no peer dependency."""

import subprocess
import sys
import unittest
from importlib.util import find_spec
from unittest.mock import call, patch

from django_cryptic_fields.errors import (
    BackendUnavailableError,
    ConfigurationError,
    InvalidCiphertextError,
)
from django_cryptic_fields.xchacha import XChaCha20Poly1305Backend

# Independent fixture: PyCryptodome 4.8.1 ChaCha20_Poly1305.new(key=KEY, nonce=NONCE),
# update(b"django-cryptic-fields:raw:v1:xchacha20-poly1305"), encrypt_and_digest(VALUE).
# These are public, disposable test inputs. PyCryptodome is not a DCF dependency.
_KEY = bytes(range(32))
_NONCE = bytes(range(24))
_VALUE = bytes.fromhex("00ff444346007f")
_TOKEN = _NONCE + bytes.fromhex("9e3d4b3cd6d2f271c3bd728173208314c36088e7947ad9")


class ConfigurationTests(unittest.TestCase):
    def test_unavailable_optional_provider_is_a_configuration_error(self):
        with patch.dict(sys.modules, {"nacl": None}), self.assertRaises(ConfigurationError) as err:
            XChaCha20Poly1305Backend(_KEY)
        self.assertIn("xchacha", str(err.exception))
        self.assertIsNone(err.exception.__context__)

    def test_key_must_be_exactly_32_raw_bytes(self):
        for bad in (b"", b"x" * 31, b"x" * 33, "private-value", bytearray(_KEY)):
            with self.subTest(t=type(bad)), self.assertRaises(ConfigurationError) as err:
                XChaCha20Poly1305Backend(bad)  # ty: ignore[invalid-argument-type]
            self.assertEqual(str(err.exception), "Invalid XChaCha20-Poly1305 key configuration.")


@unittest.skipUnless(find_spec("nacl"), "requires the xchacha extra")
class RawWireTests(unittest.TestCase):
    def test_provider_init_refusal_is_a_sanitized_configuration_error(self):
        # Exercise PyNaCl's actual import-time exception, with only the native
        # sodium_init result replaced. A fresh interpreter avoids cached imports
        # and a failed provider initialization affecting any other test.
        script = """
import sys
from unittest.mock import patch
from nacl import _sodium
from django_cryptic_fields.errors import ConfigurationError
from django_cryptic_fields.xchacha import XChaCha20Poly1305Backend

assert "nacl.bindings" not in sys.modules
real_lib = _sodium.lib

class RefusingInit:
    calls = 0

    def sodium_init(self):
        self.calls += 1
        return -1

    def __getattr__(self, name):
        return getattr(real_lib, name)

refusal = RefusingInit()
with patch.object(_sodium, "lib", refusal):
    try:
        XChaCha20Poly1305Backend(bytes(32))
    except ConfigurationError as err:
        assert str(err) == "XChaCha20-Poly1305 requires the working 'xchacha' extra."
        assert err.__context__ is None
        assert err.__cause__ is None
        assert refusal.calls == 1
    else:
        raise AssertionError("Provider refusal was not reported.")
"""
        result = subprocess.run(
            [sys.executable, "-I", "-c", script],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_bytes_subclasses_interoperate_with_the_real_pynacl_peer(self):
        from nacl.secret import Aead

        backend = XChaCha20Poly1305Backend(_KEY)
        peer = Aead(_KEY)
        aad = b"django-cryptic-fields:raw:v1:xchacha20-poly1305"
        # Public PyNaCl API returns EncryptedMessage, a subclass of bytes.
        token = peer.encrypt(_VALUE, aad, _NONCE)
        self.assertIsInstance(token, bytes)
        self.assertIsNot(type(token), bytes)
        self.assertEqual(backend.decrypt(token), _VALUE)

        class HostileBytes(bytes):
            def __len__(self) -> int:
                raise AssertionError("Do not call subclass __len__")

            def __bytes__(self) -> bytes:
                raise AssertionError("Do not call subclass __bytes__")

            def __getitem__(self, index):
                raise AssertionError("Do not call subclass __getitem__")

        self.assertEqual(backend.decrypt(HostileBytes(token)), _VALUE)
        ciphertext = backend.encrypt(HostileBytes(_VALUE))
        self.assertEqual(peer.decrypt(ciphertext, aad), _VALUE)
        with self.assertRaises(InvalidCiphertextError):
            backend.decrypt(HostileBytes(b"x" * 39))
        for bad in (bytearray(_TOKEN), memoryview(_TOKEN), "plaintext"):
            with self.subTest(t=type(bad)):
                with self.assertRaisesRegex(TypeError, r"^Plaintext must be bytes\.$"):
                    backend.encrypt(bad)  # ty: ignore[invalid-argument-type]
                with self.assertRaisesRegex(TypeError, r"^Ciphertext must be bytes\.$"):
                    backend.decrypt(bad)  # ty: ignore[invalid-argument-type]

    def test_both_directions_against_independent_fixture(self):
        backend = XChaCha20Poly1305Backend(_KEY)
        with patch("django_cryptic_fields.xchacha.urandom", return_value=_NONCE) as random:
            self.assertEqual(backend.encrypt(_VALUE), _TOKEN)
        random.assert_called_once_with(24)
        self.assertEqual(backend.decrypt(_TOKEN), _VALUE)

    def test_each_empty_write_draws_one_fresh_nonce(self):
        backend = XChaCha20Poly1305Backend(_KEY)
        nonces = (b"a" * 24, b"b" * 24)
        with patch("django_cryptic_fields.xchacha.urandom", side_effect=nonces) as random:
            for nonce in nonces:
                token = backend.encrypt(b"")
                self.assertEqual(token[:24], nonce)
                self.assertEqual(len(token), 40)
                self.assertEqual(backend.decrypt(token), b"")
        self.assertEqual(random.call_args_list, [call(24), call(24)])

    def test_authentication_and_malformed_wire_fail_with_no_sensitive_context(self):
        backend = XChaCha20Poly1305Backend(_KEY)
        invalid = [b"", b"z" * 39, _TOKEN[:-1], _TOKEN + b"\x00"]
        for pos in (0, 24, -1):
            changed = bytearray(_TOKEN)
            changed[pos] ^= 1
            invalid.append(bytes(changed))
        invalid.append(XChaCha20Poly1305Backend(_KEY[::-1]).encrypt(_VALUE))
        for token in invalid:
            with self.subTest(length=len(token)), self.assertRaises(InvalidCiphertextError) as err:
                backend.decrypt(token)
            self.assertEqual(str(err.exception), "Invalid XChaCha20-Poly1305 ciphertext.")
            self.assertIsNone(err.exception.__context__)

    def test_entropy_failure_has_no_fallback_or_provider_exception_context(self):
        backend = XChaCha20Poly1305Backend(_KEY)
        with (
            patch("django_cryptic_fields.xchacha.urandom", side_effect=OSError("test detail")) as r,
            self.assertRaises(BackendUnavailableError) as err,
        ):
            backend.encrypt(b"")
        r.assert_called_once_with(24)
        self.assertIsNone(err.exception.__context__)
        self.assertNotIn("test detail", str(err.exception))
