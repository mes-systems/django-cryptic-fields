"""Public routing contracts for the two fixed asymmetric envelope suites."""

import unittest
from functools import partial
from typing import Any
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from django.test import override_settings
from django.utils.functional import empty

from django_cryptic_fields import (
    AESGCMBackend,
    BackendRegistry,
    BatchFailureReason,
    BatchOperationError,
    ConfigurationError,
    EnvelopeBackend,
    EnvelopeLimits,
    EnvelopeSuite,
    InsecureFallbacks,
    InvalidCiphertextError,
    KeyringSnapshot,
    MLKEM1024HPKEBackend,
    MLKEM1024HPKEEncryptor,
    RouteIdentity,
    RSAOAEP256AESGCMBackend,
    RSAOAEP256AESGCMEncryptor,
    RSAOAEPBackend,
    RSAOAEPEncryptor,
)

_RSA = RouteIdentity(EnvelopeSuite.RSA_OAEP_256_AES_256_GCM, "orders", 2)
_HPKE = RouteIdentity(EnvelopeSuite.MLKEM1024_HPKE_AES_256_GCM, "orders", 3)
_AES = RouteIdentity(EnvelopeSuite.AES_256_GCM, "orders", 1)
_RSA_HEADER = b"DCF\x01\x06\x00\x00\x00\x02\x06orders"
_HPKE_HEADER = b"DCF\x01\x07\x00\x00\x00\x03\x06orders"
_PREFIX = b"DCF-inner\x01\x07billing\x07invoice"
_VALUE = b"\x00\xffDCF\x00"


def adapter(ring, backends, *, purpose="invoice", limits=None):
    return EnvelopeBackend(
        keyring=ring,
        backends=backends,
        policy_id="billing",
        purpose=purpose,
        limits=EnvelopeLimits() if limits is None else limits,
    )


class AsymmetricEnvelopeTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.rsa_key = generate_private_key(public_exponent=65537, key_size=3072)
        cls.hpke_key = MLKEM1024PrivateKey.generate()

    def setUp(self):
        from django.conf import settings

        restore = patch.object(settings, "_wrapped", empty)
        restore.start()
        self.addCleanup(restore.stop)
        settings.configure()
        self.aes = AESGCMBackend(bytes(32))
        self.rsa_backend = RSAOAEP256AESGCMBackend(self.rsa_key)
        self.hpke_backend = MLKEM1024HPKEBackend(self.hpke_key)

    def profiles(self):
        return (
            (
                _RSA,
                _RSA_HEADER,
                self.rsa_backend,
                RSAOAEP256AESGCMEncryptor(self.rsa_key.public_key()),
            ),
            (
                _HPKE,
                _HPKE_HEADER,
                self.hpke_backend,
                MLKEM1024HPKEEncryptor(self.hpke_key.public_key()),
            ),
        )

    async def test_native_public_writer_and_real_envelope_reader_interoperate(self):
        # The public writer does not assert sender identity. A recipient can
        # decrypt its real native token with a literal domain frame.
        for route, header, native, public in self.profiles():
            with self.subTest(suite=route.suite):
                ring = KeyringSnapshot(active=route, routes={route: "current"})
                backends = {"current": native}
                envelope = adapter(ring, backends)
                wrapped = BackendRegistry({"envelope": envelope}, default="envelope")
                framed = _PREFIX + header + _VALUE
                token = header + await public.aencrypt(framed)
                self.assertEqual(await wrapped.adecrypt(token), _VALUE)
                produced = envelope.encrypt(_VALUE)
                self.assertTrue(produced.startswith(header))
                self.assertEqual(native.decrypt(produced[len(header) :]), framed)
                wrong_context = adapter(ring, backends, purpose="receipt")
                with self.assertRaises(InvalidCiphertextError):
                    wrong_context.decrypt(token)

    def test_only_exact_full_backends_can_bind_their_suites(self):
        class HpkeSubclass(MLKEM1024HPKEBackend):
            pass

        for route, backend in (
            (_RSA, self.hpke_backend),
            (_HPKE, self.rsa_backend),
            (_RSA, RSAOAEPBackend(self.rsa_key)),
            (_HPKE, HpkeSubclass(self.hpke_key)),
        ):
            with self.subTest(suite=route.suite, backend=type(backend).__name__):
                ring = KeyringSnapshot(active=route, routes={route: "current"})
                with self.assertRaises(ConfigurationError):
                    adapter(ring, {"current": backend})

        for route, _, _, writer in self.profiles():
            encrypt_only: Any = writer
            ring = KeyringSnapshot(active=route, routes={route: "writer"})
            with self.assertRaises(ConfigurationError):
                adapter(ring, {"writer": encrypt_only})
            with self.assertRaises(ConfigurationError):
                BackendRegistry({"writer": encrypt_only}, default="writer")
        short_writer: Any = RSAOAEPEncryptor(self.rsa_key.public_key())
        with self.assertRaises(ConfigurationError):
            BackendRegistry({"writer": short_writer}, default="writer")

    async def test_reader_first_activation_preserves_every_configured_suite(self):
        old_ring = KeyringSnapshot(active=_AES, routes={_AES: "old"})
        original = adapter(old_ring, {"old": self.aes})
        old_token = original.encrypt(b"old")
        staged = old_ring.stage(_RSA, "rsa").stage(_HPKE, "hpke")
        backends = {"old": self.aes, "rsa": self.rsa_backend, "hpke": self.hpke_backend}
        reader = adapter(staged, backends)
        classical_writer = adapter(staged.activate(_RSA), backends)
        pq_writer = adapter(staged.activate(_HPKE), backends)
        classic = classical_writer.encrypt(_VALUE)
        pq = await pq_writer.aencrypt(b"")
        records = [classic, old_token, pq, classic]
        self.assertEqual(reader.decrypt_many(records), [_VALUE, b"old", b"", _VALUE])
        self.assertEqual(await pq_writer.adecrypt_many(records), [_VALUE, b"old", b"", _VALUE])
        self.assertEqual(original.decrypt(reader.encrypt(b"still old")), b"still old")
        for record in (classic, pq):
            with self.assertRaises(InvalidCiphertextError):
                original.decrypt(record)
        with self.assertRaises(InvalidCiphertextError):
            reader.decrypt(_RSA_HEADER + pq[len(_HPKE_HEADER) :])
        with self.assertRaises(InvalidCiphertextError):
            reader.decrypt(_HPKE_HEADER + classic[len(_RSA_HEADER) :])

    async def test_exact_budget_and_one_byte_under_for_both_suites(self):
        for route, header, native, _ in self.profiles():
            with self.subTest(suite=route.suite):
                ring = KeyringSnapshot(active=route, routes={route: "current"})
                backends = {"current": native}
                observed = len(adapter(ring, backends).encrypt(_VALUE))
                exact = adapter(
                    ring,
                    backends,
                    limits=EnvelopeLimits(max_token_bytes=observed, max_batch_bytes=2 * observed),
                )
                records = exact.encrypt_many([_VALUE, _VALUE])
                self.assertEqual([len(record) for record in records], [observed, observed])
                self.assertTrue(records[0].startswith(header))
                self.assertEqual(await exact.adecrypt_many(records), [_VALUE, _VALUE])
                below = adapter(
                    ring,
                    backends,
                    limits=EnvelopeLimits(max_token_bytes=observed - 1),
                )
                batch_below = adapter(
                    ring,
                    backends,
                    limits=EnvelopeLimits(
                        max_token_bytes=observed, max_batch_bytes=2 * observed - 1
                    ),
                )
                with (
                    patch.object(type(native), "encrypt") as encrypt,
                    patch.object(type(native), "decrypt") as decrypt,
                ):
                    with self.assertRaises(ValueError):
                        below.encrypt(_VALUE)
                    with self.assertRaises(InvalidCiphertextError):
                        below.decrypt(records[0])
                    with self.assertRaises(BatchOperationError) as failure:
                        await batch_below.aencrypt_many([_VALUE, _VALUE])
                    self.assertEqual(failure.exception.indices, ())
                    self.assertEqual(failure.exception.reason, BatchFailureReason.OPERATION_FAILED)
                    encrypt.assert_not_called()
                    decrypt.assert_not_called()

    async def test_late_structural_failure_precedes_dispatch_of_earlier_valid_group(self):
        old_ring = KeyringSnapshot(active=_AES, routes={_AES: "old"})
        old = adapter(old_ring, {"old": self.aes}).encrypt(b"old")
        for route, header, native, _ in self.profiles():
            with self.subTest(suite=route.suite):
                ring = old_ring.stage(route, "current").activate(route)
                reader = adapter(ring, {"old": self.aes, "current": native})
                good = reader.encrypt(_VALUE)
                records = [old, good, header + b"x"]
                with (
                    patch.object(AESGCMBackend, "decrypt") as decrypt_old,
                    patch.object(type(native), "decrypt") as decrypt_current,
                ):
                    with self.assertRaises(BatchOperationError) as failure:
                        await reader.adecrypt_many(records)
                    self.assertEqual(failure.exception.indices, (2,))
                    self.assertEqual(
                        failure.exception.reason, BatchFailureReason.INVALID_CIPHERTEXT
                    )
                    decrypt_old.assert_not_called()
                    decrypt_current.assert_not_called()
                self.assertEqual(reader.decrypt_many(records[:-1]), [b"old", _VALUE])

    async def test_strict_policy_checks_inactive_routes_and_permits_exact_hpke(self):
        old_ring = KeyringSnapshot(active=_AES, routes={_AES: "old"})
        pq_ring = old_ring.stage(_HPKE, "hpke").activate(_HPKE)
        mixed_ring = pq_ring.stage(_RSA, "rsa")
        safe_backends = {"old": self.aes, "hpke": self.hpke_backend}
        all_backends = {**safe_backends, "rsa": self.rsa_backend}
        mixed = adapter(mixed_ring, all_backends)
        pool = BackendRegistry({"env": mixed, "aes": self.aes}, default="aes")
        classical = adapter(mixed_ring.activate(_RSA), all_backends)
        old = classical.encrypt(_VALUE)
        safe = adapter(pq_ring, safe_backends)
        archived = adapter(old_ring, {"old": self.aes}).encrypt(b"old")
        fresh = safe.encrypt(_VALUE)

        # Even all specified fallback enums never admit local RSA encryption.
        with override_settings(
            DCF_FORCE_NIST_PQC_GUIDANCE=True,
            DCF_ACCEPTED_INSECURE_FALLBACKS=list(InsecureFallbacks),
        ):
            self.assertEqual(safe.decrypt_many([fresh, archived]), [_VALUE, b"old"])
            strict_backend = MLKEM1024HPKEBackend(self.hpke_key)
            strict = adapter(pq_ring, {"old": self.aes, "hpke": strict_backend})
            strict_pool = BackendRegistry({"env": strict}, default="env")
            self.assertEqual(
                await strict_pool.adecrypt_many(await strict_pool.aencrypt_many([_VALUE, b""])),
                [_VALUE, b""],
            )
            with self.assertRaises(ConfigurationError):
                adapter(mixed_ring, all_backends)
            with self.assertRaises(ConfigurationError):
                BackendRegistry(
                    {"hpke": self.hpke_backend, "rsa": self.rsa_backend}, default="hpke"
                )
            for operation in (
                partial(mixed.encrypt, b""),
                partial(mixed.decrypt, old),
                partial(mixed.decrypt, fresh),
                partial(pool.encrypt, b""),
                partial(pool.decrypt, archived),
                partial(mixed.encrypt_many, []),
                partial(pool.decrypt_many, []),
            ):
                with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                    operation()
            for operation in (
                partial(mixed.aencrypt, b""),
                partial(mixed.adecrypt, fresh),
                partial(mixed.aencrypt_many, []),
                partial(pool.adecrypt_many, []),
            ):
                with self.assertRaisesRegex(ConfigurationError, "not permitted"):
                    await operation()
        self.assertEqual(mixed.decrypt(old), _VALUE)
