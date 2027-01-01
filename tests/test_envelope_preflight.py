"""Backend-level, local format and size checks for envelope dispatch."""

import json
import unittest
from base64 import urlsafe_b64decode, urlsafe_b64encode
from functools import partial
from importlib.util import find_spec
from unittest.mock import patch

from django_cryptic_fields import AESGCMBackend, FernetBackend, InvalidCiphertextError
from django_cryptic_fields import _vault_batch as wire
from django_cryptic_fields.errors import BatchFailureReason, BatchOperationError
from django_cryptic_fields.vault import VaultProfile, VaultTransitBackend, close_vault_clients

PROFILE = VaultProfile(address="https://fixture.invalid", token="fixture-only")
NATIVE = b"vault:v2:YWJj"


class LocalFormatTests(unittest.TestCase):
    def test_native_size_is_exact_across_padding_and_encoding_boundaries(self):
        for backend in (
            AESGCMBackend(b"k" * 32),
            FernetBackend(urlsafe_b64encode(b"f" * 32)),
        ):
            for size in (0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 1024):
                with self.subTest(backend=type(backend).__name__, size=size):
                    token = backend.encrypt(b"x" * size)
                    self.assertEqual(backend._envelope_ciphertext_bound(size), len(token))
                    self.assertIsNone(backend._preflight_envelope_ciphertext(token))
                    self.assertEqual(backend.decrypt(token), b"x" * size)

    def test_aes_preflight_is_structural_not_an_authentication_result(self):
        backend = AESGCMBackend(b"k" * 32)
        with self.assertRaises(InvalidCiphertextError):
            backend._preflight_envelope_ciphertext(bytes(27))
        token = AESGCMBackend(b"o" * 32).encrypt(b"")
        self.assertEqual(len(token), 28)
        self.assertIsNone(backend._preflight_envelope_ciphertext(token))
        with self.assertRaises(InvalidCiphertextError):
            backend.decrypt(token)

    def test_fernet_rejects_bad_encoding_version_and_block_shape_before_decryption(self):
        backend = FernetBackend(urlsafe_b64encode(b"f" * 32))
        other = FernetBackend(urlsafe_b64encode(b"o" * 32))
        token = other.encrypt(b"")
        raw = urlsafe_b64decode(token)
        self.assertIsNone(backend._preflight_envelope_ciphertext(token))
        with self.assertRaises(InvalidCiphertextError):
            backend.decrypt(token)
        for malformed in (
            token + b"\n",
            token.rstrip(b"="),
            urlsafe_b64encode(b"\x81" + raw[1:]),
            urlsafe_b64encode(raw[:-16]),
            urlsafe_b64encode(raw + b"!"),
        ):
            with self.subTest(size=len(malformed)), self.assertRaises(InvalidCiphertextError):
                backend._preflight_envelope_ciphertext(malformed)


class VaultFormatTests(unittest.TestCase):
    def test_native_scalar_needs_no_client_randomness_or_batch_quota(self):
        backend = VaultTransitBackend(PROFILE, key="key", max_batch_bytes=1)
        with (
            patch("django_cryptic_fields.vault._borrow") as borrow,
            patch.object(wire, "uuid4") as uid,
        ):
            self.assertIsNone(backend._preflight_envelope_ciphertext(NATIVE))
            for bad in (b"vault:v0:YWJj", b"vault:v1:AB==", b"vault:v1:AA__", b"private"):
                with self.subTest(bad=bad), self.assertRaises(InvalidCiphertextError):
                    backend._preflight_envelope_ciphertext(bad)
            with self.assertRaises(BatchOperationError) as failed:
                backend._preflight_envelope_batch((NATIVE,), encrypt=False)
            self.assertEqual(
                (failed.exception.indices, failed.exception.reason),
                ((0,), BatchFailureReason.OPERATION_FAILED),
            )
            borrow.assert_not_called()
            uid.assert_not_called()

    def test_group_local_indices_and_exact_real_body_at_digit_boundary(self):
        for encrypt, value in ((False, NATIVE), (True, b"abcde")):
            with self.subTest(encrypt=encrypt):
                values = (value,) * 11
                # Measure the actual emitted JSON. The new digit at index 10
                # shifts its frame by one byte regardless of operation.
                bodies = [batch.body for batch in wire.plan(values, 1, 8192, encrypt)]
                self.assertEqual(len(bodies), 11)
                small = len(bodies[9])
                self.assertEqual(len(bodies[10]), small + 1)
                exact = VaultTransitBackend(
                    PROFILE, key="key", max_batch_items=1, max_batch_bytes=small + 1
                )
                below = VaultTransitBackend(
                    PROFILE, key="key", max_batch_items=1, max_batch_bytes=small
                )
                with (
                    patch("django_cryptic_fields.vault._borrow") as borrow,
                    patch.object(wire, "uuid4") as uid,
                ):
                    self.assertIsNone(exact._preflight_envelope_batch(values, encrypt=encrypt))
                    self.assertIsNone(below._preflight_envelope_batch(values[:10], encrypt=encrypt))
                    for run in (
                        partial(below._preflight_envelope_batch, values, encrypt=encrypt),
                        partial(below.encrypt_many if encrypt else below.decrypt_many, values),
                    ):
                        with self.assertRaises(BatchOperationError) as failed:
                            run()
                        self.assertEqual(
                            (failed.exception.indices, failed.exception.reason),
                            ((10,), BatchFailureReason.OPERATION_FAILED),
                        )
                    borrow.assert_not_called()
                    uid.assert_not_called()

    def test_late_noncanonical_vault_value_fails_with_one_local_index(self):
        backend = VaultTransitBackend(PROFILE, key="key", max_batch_items=1)
        values = (NATIVE, NATIVE, b"vault:v1:AB==")
        with (
            patch("django_cryptic_fields.vault._borrow") as borrow,
            patch.object(wire, "uuid4") as uid,
        ):
            for run in (
                lambda: backend._preflight_envelope_batch(values, encrypt=False),
                lambda: backend.decrypt_many(values),
            ):
                with self.assertRaises(BatchOperationError) as failed:
                    run()
                self.assertEqual(
                    (failed.exception.indices, failed.exception.reason),
                    ((2,), BatchFailureReason.INVALID_CIPHERTEXT),
                )
                self.assertNotIn("AB==", str(failed.exception))
            borrow.assert_not_called()
            uid.assert_not_called()

    @unittest.skipUnless(find_spec("hvac"), "requires the vault extra")
    def test_scalar_transport_still_operates_with_tiny_batch_budget(self):
        from requests import Response

        backend = VaultTransitBackend(PROFILE, key="key", max_batch_bytes=1)
        self.addCleanup(close_vault_clients, PROFILE)
        response = Response()
        response.status_code = 200
        response._content = b'{"data":{"plaintext":"YWJj"}}'
        response._content_consumed = True
        with patch("requests.sessions.Session.send", autospec=True, return_value=response) as send:
            backend._preflight_envelope_ciphertext(NATIVE)
            with self.assertRaises(BatchOperationError):
                backend._preflight_envelope_batch((NATIVE,), encrypt=False)
            send.assert_not_called()
            self.assertEqual(backend.decrypt(NATIVE), b"abc")
            send.assert_called_once()
            self.assertEqual(
                json.loads(send.call_args.args[1].body), {"ciphertext": NATIVE.decode()}
            )
