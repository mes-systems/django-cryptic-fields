#!/usr/bin/env python3
"""Installed-wheel contract witnesses for the research prototype, not release support."""

from __future__ import annotations

import asyncio
import os
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cryptography.fernet import Fernet
from django.conf import settings
from django_cryptic_fields import (
    AESGCMBackend,
    BackendRegistry,
    BatchFailureReason,
    BatchOperationError,
    ConfigurationError,
    EnvelopeBackend,
    EnvelopeLimits,
    EnvelopeSuite,
    FernetBackend,
    KeyringSnapshot,
    RouteIdentity,
)
from dcf_native_aes_research import NativeAes, NativeBatchError

from bench_modes import MAX_BATCH_BYTES, MAX_ITEM_BYTES, MAX_ITEMS, admit, comparison_mode

settings.configure(DCF_FORCE_NIST_PQC_GUIDANCE=True)


class HiddenBytes(bytes):
    def __len__(self):
        return 0

    def __bytes__(self):
        raise AssertionError("Subclass coercion ran.")

    def __getitem__(self, _):
        raise AssertionError("Subclass accessor ran.")


class HiddenTuple(tuple):
    def __len__(self):
        return 0

    def __iter__(self):
        raise AssertionError("Tuple subclass iteration ran.")


def routes(key, old_key, *, old=False, purpose="value", limit=128):
    first = RouteIdentity(EnvelopeSuite.AES_256_GCM, "research", 1)
    second = RouteIdentity(EnvelopeSuite.AES_256_GCM, "research", 2)
    return EnvelopeBackend(
        keyring=KeyringSnapshot(
            active=first if old else second, routes={first: "old", second: "active"}
        ),
        backends={"old": AESGCMBackend(old_key), "active": AESGCMBackend(key)},
        policy_id="research",
        purpose=purpose,
        limits=EnvelopeLimits(max_batch_items=limit),
    )


def corrupt(token):
    return token[:-1] + bytes([token[-1] ^ 1])


class NativeContract(unittest.TestCase):
    def setUp(self):
        self.key = os.urandom(32)
        self.old = os.urandom(32)
        self.native = NativeAes(self.key)
        self.python = AESGCMBackend(self.key)
        self.values = (b"", b"repeated", b"repeated", b"\x00\xff", b"a" * 1024)

    def test_exact_wire_both_directions(self):
        encrypted = self.native.encrypt_many(self.values)
        self.assertEqual([self.python.decrypt(item) for item in encrypted], list(self.values))
        self.assertEqual(
            self.native.decrypt_many(tuple(self.python.encrypt(item) for item in self.values)),
            list(self.values),
        )
        self.assertEqual([len(x) for x in encrypted], [len(v) + 28 for v in self.values])
        self.assertNotEqual(encrypted[1], encrypted[2])
        self.assertEqual(self.native.encrypt_many(()), [])
        self.assertEqual(self.native.decrypt_many(()), [])

    def test_tamper_wrong_key_and_index(self):
        encrypted = self.native.encrypt_many(self.values)
        bad = list(encrypted)
        bad[2] = corrupt(bad[2])
        with self.assertRaises(NativeBatchError) as raised:
            self.native.decrypt_many(tuple(bad))
        self.assertEqual(raised.exception.args, (2, "invalid_ciphertext"))
        with self.assertRaises(NativeBatchError) as raised:
            NativeAes(self.old).decrypt_many(tuple(encrypted))
        self.assertEqual(raised.exception.args, (0, "invalid_ciphertext"))
        with self.assertRaises(NativeBatchError) as raised:
            self.native.decrypt_many((encrypted[0], b"bad"))
        self.assertEqual(raised.exception.args, (1, "invalid_ciphertext"))

    def test_actual_byte_and_tuple_buffers(self):
        genuine = HiddenBytes(b"real bytes")
        output = self.native.encrypt_many(HiddenTuple((genuine,)))
        self.assertEqual(self.python.decrypt(output[0]), b"real bytes")
        self.assertEqual(self.native.decrypt_many((HiddenBytes(output[0]),)), [b"real bytes"])
        for spoof in (Mock(spec=bytes), bytearray(b"x"), memoryview(b"x"), "not bytes"):
            with self.subTest(kind=type(spoof).__name__), self.assertRaises(TypeError):
                self.native.encrypt_many((b"ok", spoof))
        with self.assertRaises(ValueError):
            NativeAes(b"short")

    def test_bounds_and_actual_lengths(self):
        with self.assertRaises(NativeBatchError) as raised:
            self.native.encrypt_many((b"",) * (MAX_ITEMS + 1))
        self.assertEqual(raised.exception.args, (None, "operation_failed"))
        oversized = HiddenBytes(b"x" * (MAX_ITEM_BYTES + 1))
        with self.assertRaises(NativeBatchError) as raised:
            self.native.encrypt_many((b"", oversized))
        self.assertEqual(raised.exception.args, (1, "operation_failed"))
        # Shared references are intentionally used: true aggregate bytes exceed
        # the bound but no allocation of every referenced buffer is needed.
        one = b"x" * (MAX_BATCH_BYTES // 4)
        with self.assertRaises(NativeBatchError) as raised:
            self.native.encrypt_many((one,) * 4)  # Output would exceed cap.
        self.assertEqual(raised.exception.args, (None, "operation_failed"))
        with self.assertRaises(BatchOperationError):
            admit((one,) * 4, encrypt=True)

    def test_actual_envelope_keyring_and_batch_validation(self):
        active = routes(self.key, self.old)
        old = routes(self.key, self.old, old=True)
        mixed = [(old if i % 2 else active).encrypt(v) for i, v in enumerate(self.values)]
        for mode in ("python", "native"):
            with self.subTest(mode=mode), comparison_mode(mode):
                candidate = routes(self.key, self.old)
                self.assertEqual(candidate.decrypt_many(mixed), list(self.values))
                written = candidate.encrypt_many(self.values)
                self.assertEqual([active.decrypt(x) for x in written], list(self.values))
                self.assertEqual(candidate.decrypt_many([]), [])
                wrong_purpose = routes(self.key, self.old, purpose="wrong")
                with self.assertRaises(BatchOperationError) as raised:
                    wrong_purpose.decrypt_many(mixed)
                self.assertEqual(raised.exception.indices, (0,))
                self.assertEqual(raised.exception.reason, BatchFailureReason.INVALID_CIPHERTEXT)
                fake = mixed.copy()
                fake[3] = corrupt(fake[3])  # mixed old/active route remaps local index
                with self.assertRaises(BatchOperationError) as raised:
                    candidate.decrypt_many(fake)
                self.assertEqual(raised.exception.indices, (3,))
                self.assertEqual(raised.exception.reason, BatchFailureReason.INVALID_CIPHERTEXT)
                # Change the clear version to another trusted reader. Native
                # decryption must still authenticate the original bytes.
                wrong_header = mixed.copy()
                wrong_header[0] = mixed[0][:5] + (1).to_bytes(4, "big") + mixed[0][9:]
                with self.assertRaises(BatchOperationError) as raised:
                    candidate.decrypt_many(wrong_header)
                self.assertEqual(raised.exception.indices, (0,))
                self.assertEqual(raised.exception.reason, BatchFailureReason.INVALID_CIPHERTEXT)
                wrong_keyring = routes(os.urandom(32), os.urandom(32))
                with self.assertRaises(BatchOperationError) as raised:
                    wrong_keyring.decrypt_many(mixed)
                self.assertEqual(raised.exception.indices, (0,))
                limited = routes(self.key, self.old, limit=2)
                with self.assertRaises(BatchOperationError):
                    limited.encrypt_many(self.values)
                # Genuine subclass admission must read underlying buffers.
                self.assertEqual(
                    candidate.decrypt_many(candidate.encrypt_many([HiddenBytes(b"x")])), [b"x"]
                )
                with self.assertRaises(TypeError):
                    candidate.encrypt_many([Mock(spec=bytes)])

    def test_late_malformed_envelope_aborts_before_provider_dispatch(self):
        fixture = routes(self.key, self.old)
        values = [fixture.encrypt(b"one"), fixture.encrypt(b"two"), b"malformed"]
        with comparison_mode("native"):
            configured = AESGCMBackend(self.key)
            witness = Mock(wraps=configured._cipher.native)
            configured._cipher.native = witness
            route = RouteIdentity(EnvelopeSuite.AES_256_GCM, "research", 2)
            target = EnvelopeBackend(
                keyring=KeyringSnapshot(active=route, routes={route: "active"}),
                backends={"active": configured},
                policy_id="research",
                purpose="value",
            )
            with self.assertRaises(BatchOperationError) as raised:
                target.decrypt_many(values)
            self.assertEqual(raised.exception.indices, (2,))
            self.assertEqual(raised.exception.reason, BatchFailureReason.INVALID_CIPHERTEXT)
            witness.decrypt_many.assert_not_called()
            with self.assertRaises(ConfigurationError):
                AESGCMBackend(HiddenBytes(self.key))

    def test_policy_denies_invalid_setting_and_incompatible_read_route(self):
        with comparison_mode("native"):
            configured = AESGCMBackend(self.key)
            registry = BackendRegistry({"local": configured}, default="local")
            native = configured._cipher.native
            witness = Mock(wraps=native)
            configured._cipher.native = witness
            try:
                settings.DCF_FORCE_NIST_PQC_GUIDANCE = "not a boolean"
                with self.assertRaises(ConfigurationError):
                    registry.encrypt_many(self.values)
                witness.encrypt_many.assert_not_called()
            finally:
                settings.DCF_FORCE_NIST_PQC_GUIDANCE = True
            settings.DCF_FORCE_NIST_PQC_GUIDANCE = False
            try:
                old = RouteIdentity(EnvelopeSuite.FERNET, "old", 1)
                new = RouteIdentity(EnvelopeSuite.AES_256_GCM, "new", 2)
                mixed = EnvelopeBackend(
                    keyring=KeyringSnapshot(active=new, routes={old: "old", new: "new"}),
                    backends={"old": FernetBackend(Fernet.generate_key()), "new": configured},
                    policy_id="research",
                    purpose="value",
                )
                settings.DCF_FORCE_NIST_PQC_GUIDANCE = True
                with self.assertRaises(ConfigurationError):
                    mixed.encrypt_many(self.values)
                witness.encrypt_many.assert_not_called()
            finally:
                settings.DCF_FORCE_NIST_PQC_GUIDANCE = True

    def test_failure_does_not_fallback_or_leak_provider_text(self):
        with comparison_mode("native"):
            configured = AESGCMBackend(self.key)
            registry = BackendRegistry({"local": configured}, default="local")
            for fake, reason, indices in (
                (
                    Mock(side_effect=RuntimeError("synthetic private provider detail")),
                    BatchFailureReason.BACKEND_UNAVAILABLE,
                    (),
                ),
                (
                    Mock(side_effect=NativeBatchError(2, "invalid_ciphertext")),
                    BatchFailureReason.INVALID_CIPHERTEXT,
                    (2,),
                ),
                (
                    Mock(return_value=[b"invalid"]),
                    BatchFailureReason.INVALID_RESULT,
                    tuple(range(len(self.values))),
                ),
                (
                    Mock(return_value=[b"invalid"] * len(self.values)),
                    BatchFailureReason.INVALID_RESULT,
                    (0,),
                ),
            ):
                configured._cipher.native = Mock(encrypt_many=fake)
                with patch.object(
                    AESGCMBackend, "encrypt", side_effect=AssertionError("Scalar replay")
                ) as scalar:
                    with self.assertRaises(BatchOperationError) as raised:
                        registry.encrypt_many(self.values)
                    scalar.assert_not_called()
                self.assertEqual(raised.exception.reason, reason)
                self.assertEqual(raised.exception.indices, indices)
                self.assertNotIn("synthetic private provider detail", str(raised.exception))
                self.assertIsNone(raised.exception.__context__)
                fake.assert_called_once()

    def test_concurrent_independent_batches(self):
        # The frozen native cipher is shared by independent callers; no result
        # buffer may be reused/mutated and each nonce comes from the OS RNG.
        with ThreadPoolExecutor(max_workers=4) as executor:
            batches = list(executor.map(lambda _: self.native.encrypt_many(self.values), range(12)))
        self.assertEqual(
            len({token for batch in batches for token in batch}), 12 * len(self.values)
        )
        self.assertTrue(
            all(
                [self.python.decrypt(item) for item in batch] == list(self.values)
                for batch in batches
            )
        )


class AsyncContract(unittest.IsolatedAsyncioTestCase):
    async def test_real_native_async_envelope(self):
        key, old = os.urandom(32), os.urandom(32)
        reference = routes(key, old)
        values = [b"", b"duplicate", b"duplicate", b"\xff"]
        with comparison_mode("native"):
            candidate = routes(key, old)
            written = await candidate.aencrypt_many(values)
            self.assertEqual([reference.decrypt(x) for x in written], values)
            self.assertEqual(
                await candidate.adecrypt_many([reference.encrypt(x) for x in values]), values
            )

    async def test_cancellation_after_dispatch_does_not_replay(self):
        key = os.urandom(32)
        started, release, finished = threading.Event(), threading.Event(), threading.Event()
        with comparison_mode("native"):
            configured = AESGCMBackend(key)
            actual = configured._cipher.native
            registry = BackendRegistry({"local": configured}, default="local")

            def blocking(values):
                started.set()
                try:
                    if not release.wait(5):
                        raise RuntimeError("Test release deadline.")
                    return actual.encrypt_many(values)
                finally:
                    finished.set()

            native = Mock(encrypt_many=Mock(side_effect=blocking))
            configured._cipher.native = native
            task = asyncio.create_task(registry.aencrypt_many([b"one", b"two"]))
            try:
                async with asyncio.timeout(5):
                    while not started.is_set():
                        await asyncio.sleep(0.001)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            finally:
                release.set()
                async with asyncio.timeout(5):
                    while not finished.is_set():
                        await asyncio.sleep(0.001)
            native.encrypt_many.assert_called_once()

    async def test_cancel_before_executor_dispatch(self):
        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
        started, release = threading.Event(), threading.Event()

        def occupy():
            started.set()
            release.wait(5)

        occupying = loop.run_in_executor(None, occupy)
        try:
            async with asyncio.timeout(5):
                while not started.is_set():
                    await asyncio.sleep(0.001)
            with comparison_mode("native"):
                configured = AESGCMBackend(os.urandom(32))
                witness = Mock(wraps=configured._cipher.native)
                configured._cipher.native = witness
                registry = BackendRegistry({"local": configured}, default="local")
                task = asyncio.create_task(registry.aencrypt_many([b"one", b"two"]))
                await asyncio.sleep(0.01)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                release.set()
                await occupying
                await asyncio.to_thread(lambda: None)
                witness.encrypt_many.assert_not_called()
        finally:
            release.set()
            await occupying


if __name__ == "__main__":
    unittest.main(verbosity=2)
