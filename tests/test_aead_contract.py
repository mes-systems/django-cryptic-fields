"""Public raw:v1 wire and registry behavior, tested as a consumer of the wheel."""

import os
import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from django_cryptic_fields import (
    AESGCMBackend,
    BackendRegistry,
    BatchFailureReason,
    BatchOperationError,
    InvalidCiphertextError,
)

# Public wire contract, deliberately not imported from the writer under test.
AAD = b"django-cryptic-fields:raw:v1:aes-256-gcm"


class RawAesContractTests(unittest.IsolatedAsyncioTestCase):
    async def test_external_records_require_the_raw_v1_domain_in_both_directions(self):
        key = AESGCM.generate_key(bit_length=256)
        registry = BackendRegistry({"raw": AESGCMBackend(key)}, default="raw")
        peer = AESGCM(key)
        plain = b"\x00\xff\x00doc\n"

        written = await registry.aencrypt(plain)
        self.assertEqual(peer.decrypt(written[:12], written[12:], AAD), plain)

        def from_peer(domain: bytes) -> bytes:
            nonce = os.urandom(12)
            return nonce + peer.encrypt(nonce, plain, domain)

        self.assertEqual(registry.decrypt(from_peer(AAD)), plain)
        # Genuine upstream AES-GCM record for another application, not raw:v1.
        with self.assertRaises(InvalidCiphertextError):
            await registry.adecrypt(from_peer(b"other-application"))

    async def test_batch_fallback_with_real_backends_is_ordered_and_all_or_error(self):
        registry = BackendRegistry(
            {
                "primary": AESGCMBackend(AESGCM.generate_key(bit_length=256)),
                "other": AESGCMBackend(AESGCM.generate_key(bit_length=256)),
            },
            default="primary",
        )
        values = [b"\x00\xff", b"\x00\xff", b""]
        self.assertEqual(await registry.adecrypt_many(registry.encrypt_many(values)), values)
        tokens = await registry.aencrypt_many(values)
        self.assertEqual(registry.decrypt_many(tokens), values)

        # Valid for the other configured key only; the valid prefix must not be returned.
        tokens[1] = registry.encrypt(values[1], backend="other")
        with self.assertRaises(BatchOperationError) as failed:
            await registry.adecrypt_many(tokens)
        self.assertEqual(failed.exception.indices, (1,))
        self.assertEqual(failed.exception.reason, BatchFailureReason.INVALID_CIPHERTEXT)
