"""Public installed-wheel behavior across the XChaCha raw and envelope boundaries."""

import os
import threading
import unittest
from importlib.util import find_spec
from unittest.mock import patch

from cryptography.fernet import Fernet

from django_cryptic_fields import (
    AESGCMBackend,
    BackendRegistry,
    BatchFailureReason,
    BatchOperationError,
    EnvelopeBackend,
    EnvelopeLimits,
    EnvelopeSuite,
    FernetBackend,
    InvalidCiphertextError,
    KeyringSnapshot,
    RouteIdentity,
    XChaCha20Poly1305Backend,
)

# Independent PyCryptodome ChaCha20_Poly1305 fixture (4.8.1), no DCF encoder:
# key = bytes(range(32)), nonce = bytes(range(24)), update(AAD),
# encrypt_and_digest(PREFIX + VALUE); envelope = HEADER + nonce + ciphertext + tag.
_KEY = bytes(range(32))
_AAD = b"django-cryptic-fields:raw:v1:xchacha20-poly1305"
_HEADER = bytes.fromhex("44 43 46 01 05 00 00 00 02 06") + b"orders"
_PREFIX = b"DCF-inner\x01\x07billing\x07invoice" + _HEADER
_VALUE = b"\x00\xffDCF\x00"
_RECORD = _HEADER + bytes.fromhex(
    "000102030405060708090a0b0c0d0e0f1011121314151617"
    "da814952f9bce3cb414521aca23ec48125202fcc93a072821c7f7bf57bacf0595e06"
    "b4e22e156d01a7e6aea68b62156297ed6816dffa245d50f3a968fa7f0310"
)


def adapter(ring, backends, *, purpose="invoice", limits=None):
    return EnvelopeBackend(
        keyring=ring,
        backends=backends,
        policy_id="billing",
        purpose=purpose,
        limits=EnvelopeLimits() if limits is None else limits,
    )


@unittest.skipUnless(find_spec("nacl"), "requires the xchacha extra")
class XChaChaContractTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.route = RouteIdentity(EnvelopeSuite.XCHACHA20_POLY1305, "orders", 2)
        self.ring = KeyringSnapshot(active=self.route, routes={self.route: "new"})
        self.native = XChaCha20Poly1305Backend(_KEY)
        self.backends = {"new": self.native}

    async def test_external_envelope_and_peer_can_read_actual_writer_and_reject_wrong_domain(self):
        from nacl.secret import Aead

        peer = Aead(_KEY)
        writer = adapter(self.ring, self.backends)
        self.assertEqual(await writer.adecrypt(_RECORD), _VALUE)
        produced = writer.encrypt(_VALUE)
        self.assertTrue(produced.startswith(_HEADER))
        self.assertEqual(peer.decrypt(produced[len(_HEADER) :], _AAD), _PREFIX + _VALUE)

        # A genuine record under the same key with the correct authenticated
        # inner frame, but using another application's native AEAD domain.
        other = bytes(peer.encrypt(_PREFIX + _VALUE, b"other-app"))
        self.assertEqual(peer.decrypt(other, b"other-app"), _PREFIX + _VALUE)
        with self.assertRaises(InvalidCiphertextError):
            writer.decrypt(_HEADER + other)

    async def test_real_pynacl_bytes_subclass_is_opaque_envelope_payload(self):
        from nacl.secret import Aead

        peer = Aead(_KEY)
        opaque = peer.encrypt(_VALUE, _AAD, bytes(range(24)))
        self.assertIsInstance(opaque, bytes)
        self.assertIsNot(type(opaque), bytes)
        expected = bytes(opaque)
        writer = adapter(self.ring, self.backends)
        registry = BackendRegistry({"envelope": writer}, default="envelope")
        for consumer in (writer, registry):
            for mode in ("sync", "async"):
                with self.subTest(consumer=type(consumer).__name__, mode=mode):
                    if mode == "sync":
                        decoded = consumer.decrypt(consumer.encrypt(opaque))
                        decoded_many = consumer.decrypt_many(consumer.encrypt_many([opaque, b""]))
                    else:
                        decoded = await consumer.adecrypt(await consumer.aencrypt(opaque))
                        decoded_many = await consumer.adecrypt_many(
                            await consumer.aencrypt_many([opaque, b""])
                        )
                    self.assertIs(type(decoded), bytes)
                    self.assertEqual(decoded, expected)
                    self.assertEqual(decoded_many, [expected, b""])
                    self.assertEqual(peer.decrypt(decoded, _AAD), _VALUE)

    async def test_native_async_runs_real_encryption_off_loop(self):
        loop_thread = threading.get_ident()
        observed = []
        encrypt = XChaCha20Poly1305Backend.encrypt

        def observe(instance, value):
            observed.append(threading.get_ident())
            return encrypt(instance, value)

        with patch.object(XChaCha20Poly1305Backend, "encrypt", new=observe):
            token = await self.native.aencrypt(_VALUE)
        self.assertEqual(self.native.decrypt(token), _VALUE)
        self.assertEqual(len(observed), 1)
        self.assertNotEqual(observed[0], loop_thread)

    async def test_reader_first_activation_preserves_three_suites_and_original_failure_position(
        self,
    ):
        aes = RouteIdentity(EnvelopeSuite.AES_256_GCM, "orders", 1)
        fernet = RouteIdentity(EnvelopeSuite.FERNET, "older", 1)
        ring = KeyringSnapshot(active=aes, routes={aes: "aes", fernet: "fernet"})
        old_backends = {
            "aes": AESGCMBackend(os.urandom(32)),
            "fernet": FernetBackend(Fernet.generate_key()),
        }
        old = adapter(ring, old_backends)
        archived = adapter(ring.activate(fernet), old_backends).encrypt(b"archived")
        staged = ring.stage(self.route, "new")
        all_backends = {**old_backends, **self.backends}
        reader = adapter(staged, all_backends)
        writer = adapter(staged.activate(self.route), all_backends)
        old_token = reader.encrypt(b"previous")
        self.assertEqual(old.decrypt(old_token), b"previous")
        fresh = await writer.aencrypt(b"new")
        with self.assertRaises(InvalidCiphertextError):
            old.decrypt(fresh)
        records = [archived, fresh, old_token, fresh]
        self.assertEqual(
            await reader.adecrypt_many(records), [b"archived", b"new", b"previous", b"new"]
        )
        self.assertEqual(writer.decrypt_many(records), [b"archived", b"new", b"previous", b"new"])
        records[-1] = fresh[:-1] + bytes([fresh[-1] ^ 1])
        for mode in ("sync", "async"):
            with (
                self.subTest(mode=mode),
                self.assertRaises(BatchOperationError) as failed,
            ):
                if mode == "async":
                    await reader.adecrypt_many(records)
                else:
                    reader.decrypt_many(records)
            self.assertEqual(
                (failed.exception.indices, failed.exception.reason),
                ((3,), BatchFailureReason.INVALID_CIPHERTEXT),
            )

    def test_authentic_native_body_cannot_be_relabelled_to_another_configured_route_or_purpose(
        self,
    ):
        # Deliberately duplicate key material in two distinct test-only objects:
        # native authentication succeeds, so only the inner context can reject it.
        third = RouteIdentity(self.route.suite, "orders", 3)
        table = self.ring.stage(third, "third")
        backends = {**self.backends, "third": XChaCha20Poly1305Backend(_KEY)}
        raw = _RECORD[len(_HEADER) :]
        self.assertEqual(backends["third"].decrypt(raw), _PREFIX + _VALUE)
        other_header = _HEADER[:8] + b"\x03" + _HEADER[9:]
        for reader, record in (
            (adapter(table, backends), other_header + raw),
            (adapter(table, backends, purpose="receipt"), _RECORD),
        ):
            with (
                self.subTest(record=record[: len(_HEADER)]),
                self.assertRaises(InvalidCiphertextError),
            ):
                reader.decrypt(record)

    async def test_exact_budget_and_one_byte_over_fail_before_native_operations(self):
        size = len(_RECORD)
        exact = adapter(
            self.ring,
            self.backends,
            limits=EnvelopeLimits(max_token_bytes=size, max_batch_bytes=2 * size),
        )
        records = await exact.aencrypt_many([_VALUE, _VALUE])
        self.assertEqual([len(record) for record in records], [size, size])
        self.assertEqual(exact.decrypt_many(records), [_VALUE, _VALUE])

        below = adapter(
            self.ring,
            self.backends,
            limits=EnvelopeLimits(max_token_bytes=size, max_batch_bytes=2 * size - 1),
        )
        with (
            patch.object(XChaCha20Poly1305Backend, "encrypt") as encrypt,
            patch.object(XChaCha20Poly1305Backend, "decrypt") as decrypt,
        ):
            with self.assertRaises(BatchOperationError) as outbound:
                await below.aencrypt_many([_VALUE, _VALUE])
            with self.assertRaises(BatchOperationError) as inbound:
                below.decrypt_many(records)
            for failure in (outbound.exception, inbound.exception):
                self.assertEqual(
                    (failure.indices, failure.reason), ((), BatchFailureReason.OPERATION_FAILED)
                )
            encrypt.assert_not_called()
            decrypt.assert_not_called()

    async def test_impossible_xchacha_body_lengths_reject_before_earlier_aes_group(self):
        aes = RouteIdentity(EnvelopeSuite.AES_256_GCM, "orders", 1)
        ring = self.ring.stage(aes, "previous")
        backends = {**self.backends, "previous": AESGCMBackend(os.urandom(32))}
        broad = adapter(ring, backends)
        reader = adapter(ring, backends, limits=EnvelopeLimits(max_plaintext_bytes=len(_VALUE)))
        old = adapter(ring.activate(aes), backends).encrypt(b"old")
        empty = broad.encrypt(b"")
        exact = broad.encrypt(_VALUE)
        over = broad.encrypt(_VALUE + b"\x00")
        # Authentic native ciphertext, but one byte too short to hold even
        # the authenticated envelope prefix (not a truncated AEAD tag).
        short = _HEADER + self.native.encrypt(_PREFIX[:-1])
        self.assertEqual(self.native.decrypt(short[len(_HEADER) :]), _PREFIX[:-1])
        self.assertEqual(len(short), len(empty) - 1)
        self.assertEqual(len(over), len(exact) + 1)
        for mode in ("sync", "async"):
            with self.subTest(mode=mode, case="exact bounds"):
                records = [old, empty, exact]
                result = (
                    reader.decrypt_many(records)
                    if mode == "sync"
                    else await reader.adecrypt_many(records)
                )
                self.assertEqual(result, [b"old", b"", _VALUE])
            for record in (short, over):
                with (
                    self.subTest(mode=mode, token_size=len(record)),
                    patch.object(
                        AESGCMBackend, "decrypt", autospec=True, side_effect=AESGCMBackend.decrypt
                    ) as decrypt_aes,
                    patch.object(
                        XChaCha20Poly1305Backend,
                        "decrypt",
                        autospec=True,
                        side_effect=XChaCha20Poly1305Backend.decrypt,
                    ) as decrypt_xchacha,
                ):
                    with self.assertRaises(BatchOperationError) as failed:
                        if mode == "sync":
                            reader.decrypt_many([old, exact, record])
                        else:
                            await reader.adecrypt_many([old, exact, record])
                    self.assertEqual(failed.exception.indices, (2,))
                    self.assertIs(failed.exception.reason, BatchFailureReason.INVALID_CIPHERTEXT)
                    decrypt_aes.assert_not_called()
                    decrypt_xchacha.assert_not_called()

    async def test_short_final_xchacha_body_refuses_before_other_suites_dispatch(self):
        aes = RouteIdentity(EnvelopeSuite.AES_256_GCM, "orders", 1)
        ring = self.ring.stage(aes, "previous").activate(aes)
        reader = adapter(ring, {**self.backends, "previous": AESGCMBackend(os.urandom(32))})
        old = reader.encrypt(b"old")
        with (
            patch.object(AESGCMBackend, "decrypt") as decrypt_aes,
            patch.object(XChaCha20Poly1305Backend, "decrypt") as decrypt_new,
        ):
            with self.assertRaises(BatchOperationError) as failed:
                await reader.adecrypt_many([old, _RECORD, _HEADER + bytes(39)])
            self.assertEqual(
                (failed.exception.indices, failed.exception.reason),
                ((2,), BatchFailureReason.INVALID_CIPHERTEXT),
            )
            decrypt_aes.assert_not_called()
            decrypt_new.assert_not_called()
