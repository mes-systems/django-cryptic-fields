import asyncio
import threading
import unittest
from unittest.mock import call, patch

from django_cryptic_fields.aead import AESGCMBackend
from django_cryptic_fields.errors import ConfigurationError, InvalidCiphertextError

# Fixed interoperability fixture from Node 24 node:crypto / OpenSSL 3.5.10:
# createCipheriv('aes-256-gcm', KEY, NONCE, {authTagLength: 16}),
# setAAD(Buffer.from('django-cryptic-fields:raw:v1:aes-256-gcm')),
# then concatenate nonce, update(VALUE), final(), getAuthTag(). Never use these keys in production.
_KEY = bytes(range(32))
_NONCE = bytes(range(12))
_VALUE = bytes.fromhex("00ff444346007f")
_TOKEN = bytes.fromhex("000102030405060708090a0b47fd925883e5bdbba1fa1f95af99c9e248fc8048c742f4")


class AESGCMBackendTests(unittest.TestCase):
    def test_wire_interoperability_in_both_directions(self):
        backend = AESGCMBackend(_KEY)
        with patch("django_cryptic_fields.aead.urandom", return_value=_NONCE) as random:
            self.assertEqual(backend.encrypt(_VALUE), _TOKEN)
        random.assert_called_once_with(12)
        self.assertEqual(backend.decrypt(_TOKEN), _VALUE)

    def test_draws_each_nonce_and_supports_empty_bytes(self):
        backend = AESGCMBackend(_KEY)
        first_nonce, second_nonce = b"a" * 12, b"b" * 12
        with patch(
            "django_cryptic_fields.aead.urandom", side_effect=[first_nonce, second_nonce]
        ) as random:
            for nonce in (first_nonce, second_nonce):
                token = backend.encrypt(b"")
                self.assertEqual(token[:12], nonce)
                self.assertEqual(len(token), 28)
                self.assertEqual(backend.decrypt(token), b"")
        self.assertEqual(random.call_args_list, [call(12), call(12)])

    def test_authentication_and_malformed_inputs_have_one_bounded_error(self):
        backend = AESGCMBackend(_KEY)
        altered = []
        for position in (0, 12, -1):  # nonce, payload, tag
            candidate = bytearray(_TOKEN)
            candidate[position] ^= 1
            altered.append(bytes(candidate))
        for candidate in (
            *altered,
            b"",
            b"x" * 27,
            _TOKEN[:-1],
            _TOKEN + b"\x00",
            AESGCMBackend(_KEY[::-1]).encrypt(_VALUE),
        ):
            with (
                self.subTest(length=len(candidate)),
                self.assertRaises(InvalidCiphertextError) as error,
            ):
                backend.decrypt(candidate)
            self.assertEqual(str(error.exception), "Invalid AES-256-GCM ciphertext.")
            self.assertIsNone(error.exception.__context__)

    def test_rejects_non_raw_or_wrong_length_keys(self):
        for bad in (
            None,
            "private-text",
            bytearray(_KEY),
            memoryview(_KEY),
            b"",
            b"x" * 16,
            b"x" * 24,
            b"x" * 31,
            b"x" * 33,
        ):
            with self.subTest(type=type(bad)), self.assertRaises(ConfigurationError) as error:
                AESGCMBackend(bad)  # ty: ignore[invalid-argument-type]
            self.assertEqual(str(error.exception), "Invalid AES-256-GCM key configuration.")

    def test_text_is_never_coerced_or_treated_as_plaintext(self):
        backend = AESGCMBackend(_KEY)
        with self.assertRaisesRegex(TypeError, r"^Plaintext must be bytes\.$"):
            backend.encrypt("private-value")  # ty: ignore[invalid-argument-type]
        with self.assertRaisesRegex(TypeError, r"^Ciphertext must be bytes\.$"):
            backend.decrypt("private-value")  # ty: ignore[invalid-argument-type]


class AsyncAESGCMBackendTests(unittest.IsolatedAsyncioTestCase):
    async def test_async_interoperability(self):
        backend = AESGCMBackend(_KEY)
        self.assertEqual(backend.decrypt(await backend.aencrypt(_VALUE)), _VALUE)
        self.assertEqual(await backend.adecrypt(_TOKEN), _VALUE)
        with self.assertRaises(InvalidCiphertextError):
            await backend.adecrypt(b"invalid")

    async def test_cancel_after_dispatch_runs_once_outside_event_loop(self):
        backend = AESGCMBackend(_KEY)
        loop = asyncio.get_running_loop()
        loop_thread = threading.get_ident()
        entered, returned = asyncio.Event(), asyncio.Event()
        release = threading.Event()
        worker_threads = []
        results = []
        original_encrypt = AESGCMBackend.encrypt

        def controlled_encrypt(instance: AESGCMBackend, plaintext: bytes) -> bytes:
            worker_threads.append(threading.get_ident())
            self.assertNotEqual(worker_threads[-1], loop_thread)
            self.assertIs(instance, backend)
            loop.call_soon_threadsafe(entered.set)
            if not release.wait(5):
                raise AssertionError("Test did not release dispatched encryption")
            token = original_encrypt(instance, plaintext)
            results.append(token)
            loop.call_soon_threadsafe(returned.set)
            return token

        with patch.object(AESGCMBackend, "encrypt", new=controlled_encrypt):
            pending = asyncio.create_task(backend.aencrypt(_VALUE))
            try:
                await asyncio.wait_for(entered.wait(), 5)
                pending.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await pending
            finally:
                release.set()
                await asyncio.gather(pending, return_exceptions=True)
            await asyncio.wait_for(returned.wait(), 5)
        self.assertTrue(pending.cancelled())
        self.assertEqual(len(worker_threads), 1)
        self.assertEqual(len(results), 1)
        self.assertEqual(backend.decrypt(results[0]), _VALUE)
