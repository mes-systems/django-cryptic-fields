import asyncio
import base64
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM1024PrivateKey,
    MLKEM1024PublicKey,
)
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite

from django_cryptic_fields.errors import (
    BackendUnavailableError,
    ConfigurationError,
    InvalidCiphertextError,
)
from django_cryptic_fields.hpke import MLKEM1024HPKEBackend, MLKEM1024HPKEEncryptor

# PUBLIC interop fixture; never use its private seed to protect real data.
# Go 1.27.5 crypto/hpke (independent implementation) generated the stored token:
# sk, _ := hpke.MLKEM1024().NewPrivateKey([]byte{0,1,...,63})
# token, _ := hpke.Seal(sk.PublicKey(), hpke.HKDFSHA512(), hpke.AES256GCM(), info, pt)
# Mode Base; KEM/KDF/AEAD IDs = 0x0042/0x0003/0x0002. No external AAD.
_INFO = b"django-cryptic-fields:raw:v1:mlkem1024-hpke-hkdf-sha512-aes-256-gcm"
_PLAINTEXT = b"Public DCF HPKE interoperability fixture, version 1.\x00\xff"
_GO_TOKEN = base64.b64decode(
    (Path(__file__).parent / "fixtures" / "go-hpke-mlkem1024-sha512-aes256.b64").read_bytes()
)


class HPKETests(unittest.TestCase):
    def setUp(self):
        self.key = MLKEM1024PrivateKey.from_seed_bytes(bytes(range(64)))
        self.reader = MLKEM1024HPKEBackend(self.key)
        self.writer = MLKEM1024HPKEEncryptor(self.key.public_key())

    def test_decodes_go_wire_fixture_and_matches_profile_on_encrypt(self):
        self.assertEqual(self.reader.decrypt(_GO_TOKEN), _PLAINTEXT)
        suite = Suite(KEM.MLKEM1024, KDF.HKDF_SHA512, AEAD.AES_256_GCM)
        for value in (b"", b"\x00\xffraw", _PLAINTEXT):
            token = self.writer.encrypt(value)
            self.assertEqual(len(token), len(value) + 1584)
            self.assertEqual(suite.decrypt(token, self.key, info=_INFO), value)
            second = self.reader.encrypt(value)
            self.assertNotEqual(token, second)
            self.assertEqual(self.reader.decrypt(second), value)

    def test_context_recipient_and_malformed_tokens_share_one_bounded_failure(self):
        suite = Suite(KEM.MLKEM1024, KDF.HKDF_SHA512, AEAD.AES_256_GCM)
        other = MLKEM1024HPKEBackend(MLKEM1024PrivateKey.generate())
        for candidate in (
            suite.encrypt(_PLAINTEXT, self.key.public_key(), info=b"another protocol"),
            other.encrypt(_PLAINTEXT),
            b"",
            bytes(1583),
            _GO_TOKEN[:-1],
            _GO_TOKEN + b"!",
            bytes([_GO_TOKEN[0] ^ 1]) + _GO_TOKEN[1:],
            _GO_TOKEN[:-1] + bytes([_GO_TOKEN[-1] ^ 1]),
        ):
            with (
                self.subTest(length=len(candidate)),
                self.assertRaises(InvalidCiphertextError) as e,
            ):
                self.reader.decrypt(candidate)
            self.assertEqual(str(e.exception), "Invalid ML-KEM-1024 HPKE ciphertext.")
            self.assertIsNone(e.exception.__context__)

    def test_key_roles_size_and_public_only_surface(self):
        other = MLKEM768PrivateKey.generate()
        for wrong in (
            object(),
            self.key,
            other.public_key(),
            self.key.public_key().public_bytes_raw(),
        ):
            with self.subTest(key=type(wrong)), self.assertRaises(ConfigurationError):
                MLKEM1024HPKEEncryptor(wrong)  # ty: ignore[invalid-argument-type]
        for wrong in (object(), self.key.public_key(), other, bytes(range(64))):
            with self.subTest(key=type(wrong)), self.assertRaises(ConfigurationError):
                MLKEM1024HPKEBackend(wrong)  # ty: ignore[invalid-argument-type]
        self.assertFalse(hasattr(self.writer, "decrypt"))
        self.assertFalse(hasattr(self.writer, "adecrypt"))

    def test_foreign_key_implementations_are_refused_before_any_key_operation(self):
        # Suite accepts ABC implementations and dispatches their KEM callbacks;
        # DCF's fixed local suite is deliberately narrower, not a provider API.
        class ForeignKey:
            def public_key(self):
                raise AssertionError("foreign key was queried")

            def encapsulate(self):
                raise AssertionError("foreign key was used")

            def decapsulate(self, _):
                raise AssertionError("foreign key was used")

        MLKEM1024PublicKey.register(ForeignKey)
        MLKEM1024PrivateKey.register(ForeignKey)
        with self.assertRaises(ConfigurationError):
            MLKEM1024HPKEBackend(ForeignKey())  # ty: ignore[invalid-argument-type]
        with self.assertRaises(ConfigurationError):
            MLKEM1024HPKEEncryptor(ForeignKey())  # ty: ignore[invalid-argument-type]

    def test_uses_actual_byte_buffers_only_and_does_not_invoke_caller_hooks(self):
        class ByteSubclass(bytes):
            def __len__(self):
                raise AssertionError("overridden length called")

            def __bytes__(self):
                raise AssertionError("overridden bytes called")

            def __getitem__(self, _):
                raise AssertionError("overridden index called")

        class Proxy:
            @property
            def __class__(self):
                raise AssertionError("dynamic class called")

        self.assertEqual(self.reader.decrypt(ByteSubclass(_GO_TOKEN)), _PLAINTEXT)
        self.assertEqual(
            self.reader.decrypt(self.writer.encrypt(ByteSubclass(_PLAINTEXT))), _PLAINTEXT
        )
        for item in (Proxy(), bytearray(), "private"):
            with self.assertRaisesRegex(TypeError, r"^Plaintext must be bytes\.$"):
                self.writer.encrypt(item)  # ty: ignore[invalid-argument-type]
            with self.assertRaisesRegex(TypeError, r"^Ciphertext must be bytes\.$"):
                self.reader.decrypt(item)  # ty: ignore[invalid-argument-type]
        with self.assertRaises(ConfigurationError):
            MLKEM1024HPKEBackend(Proxy())  # ty: ignore[invalid-argument-type]

    def test_provider_unavailability_is_not_invalid_ciphertext_or_a_fallback(self):
        # An alternative platform build may not expose ML-KEM. Never use another suite.
        from django_cryptic_fields import hpke

        hpke._provider.cache_clear()
        self.addCleanup(hpke._provider.cache_clear)
        with (
            patch.object(
                MLKEM1024PrivateKey, "from_seed_bytes", side_effect=UnsupportedAlgorithm("secret")
            ),
            self.assertRaises(BackendUnavailableError) as error,
        ):
            MLKEM1024HPKEEncryptor(self.key.public_key())
        self.assertNotIn("secret", str(error.exception))
        self.assertIsNone(error.exception.__context__)


class AsyncHPKETests(unittest.IsolatedAsyncioTestCase):
    async def test_real_calls_run_on_worker_threads_and_match_sync(self):
        key = MLKEM1024PrivateKey.from_seed_bytes(bytes(range(64)))
        reader = MLKEM1024HPKEBackend(key)
        writer = MLKEM1024HPKEEncryptor(key.public_key())
        loop_thread = threading.get_ident()
        for obj, operation, value in (
            (writer, "encrypt", _PLAINTEXT),
            (reader, "encrypt", _PLAINTEXT),
            (reader, "decrypt", _GO_TOKEN),
        ):
            original = getattr(type(obj), operation)
            threads = []

            def observed(instance, value, *, threads=threads, original=original):
                threads.append(threading.get_ident())
                return original(instance, value)

            with patch.object(type(obj), operation, observed):
                result = await asyncio.wait_for(getattr(obj, "a" + operation)(value), 5)
            self.assertEqual(len(threads), 1)
            self.assertNotEqual(threads[0], loop_thread)
            self.assertEqual(
                reader.decrypt(result) if operation == "encrypt" else result, _PLAINTEXT
            )
