import asyncio
import threading
import unittest
from collections.abc import Iterator, Sequence
from typing import overload
from unittest.mock import patch

from cryptography.fernet import Fernet

from django_cryptic_fields._envelope import EnvelopeBackend, EnvelopeLimits
from django_cryptic_fields._envelope_codec import EnvelopeSuite, RouteIdentity
from django_cryptic_fields._keyring import KeyringSnapshot
from django_cryptic_fields.aead import AESGCMBackend
from django_cryptic_fields.errors import (
    BatchFailureReason,
    BatchOperationError,
    ConfigurationError,
    InvalidCiphertextError,
)
from django_cryptic_fields.fernet import FernetBackend

_AES_ROUTE = RouteIdentity(EnvelopeSuite.AES_256_GCM, "local", 1)
_OLD_ROUTE = RouteIdentity(EnvelopeSuite.FERNET, "local", 1)


def _local(*, limits: EnvelopeLimits | None = None) -> EnvelopeBackend:
    return EnvelopeBackend(
        keyring=KeyringSnapshot(active=_AES_ROUTE, routes={_AES_ROUTE: "local"}),
        backends={"local": AESGCMBackend(bytes(range(32)))},
        policy_id="profile",
        purpose="notification",
        limits=limits if limits is not None else EnvelopeLimits(),
    )


class _UnboundedSequence(Sequence[bytes]):
    def __init__(self) -> None:
        self.reads = 0

    def __len__(self) -> int:
        raise AssertionError("The adapter must not trust an application length hint.")

    @overload
    def __getitem__(self, index: int) -> bytes: ...

    @overload
    def __getitem__(self, index: slice) -> Sequence[bytes]: ...

    def __getitem__(self, index: int | slice) -> bytes | Sequence[bytes]:
        self.reads += 1
        return b"x"


class _BlockingSequence(Sequence[bytes]):
    def __init__(self, loop: asyncio.AbstractEventLoop, entered: asyncio.Event) -> None:
        self.loop = loop
        self.entered = entered
        self.release = threading.Event()
        self.finished = threading.Event()
        self.thread: int | None = None
        self.traversals = 0

    def __len__(self) -> int:
        raise AssertionError("Iteration must not trust custom length.")

    @overload
    def __getitem__(self, index: int) -> bytes: ...

    @overload
    def __getitem__(self, index: slice) -> Sequence[bytes]: ...

    def __getitem__(self, index: int | slice) -> bytes | Sequence[bytes]:
        raise AssertionError("Only one traversal is needed.")

    def __iter__(self) -> Iterator[bytes]:
        self.traversals += 1
        self.thread = threading.get_ident()
        self.loop.call_soon_threadsafe(self.entered.set)
        try:
            if not self.release.wait(5):
                raise AssertionError("Sequence iteration stalled.")
            yield b"first"
            yield b""
        finally:
            self.finished.set()


class EnvelopeAdapterTests(unittest.TestCase):
    def test_exact_concrete_suite_and_snapshot_binding(self) -> None:
        old = FernetBackend(Fernet.generate_key())
        current = AESGCMBackend(bytes(range(32)))
        ring = KeyringSnapshot(active=_OLD_ROUTE, routes={_OLD_ROUTE: "old"})

        for backends in (
            {"old": current},
            {"new": old},
            {"old": old, "new": current},
        ):
            with self.subTest(aliases=tuple(backends)), self.assertRaises(ConfigurationError):
                EnvelopeBackend(
                    keyring=ring, backends=backends, policy_id="profile", purpose="notification"
                )

        another = RouteIdentity(EnvelopeSuite.FERNET, "local", 2)
        with self.assertRaises(ConfigurationError):
            EnvelopeBackend(
                keyring=ring.stage(another, "new"),
                backends={"old": old, "new": old},
                policy_id="profile",
                purpose="notification",
            )

        mutable = {"old": old}
        adapter = EnvelopeBackend(
            keyring=ring, backends=mutable, policy_id="profile", purpose="notification"
        )
        token = adapter.encrypt(b"original")
        mutable["old"] = FernetBackend(Fernet.generate_key())
        self.assertEqual(adapter.decrypt(token), b"original")

    def test_limits_are_positive_bounded_exact_integers(self) -> None:
        cases = (
            {"max_plaintext_bytes": True},
            {"max_token_bytes": 0},
            {"max_batch_items": 1025},
            {"max_plaintext_bytes": 16 * 1024 * 1024 + 1},
            {"max_token_bytes": 32 * 1024 * 1024 + 1},
            {"max_batch_bytes": 64 * 1024 * 1024 + 1},
        )
        for params in cases:
            with self.subTest(params=params), self.assertRaises(ConfigurationError):
                EnvelopeLimits(**params)

    def test_exact_per_value_bounds_and_decrypted_plaintext_bound(self) -> None:
        broad = _local()
        token_bytes = len(broad.encrypt(b"abc"))
        bounded = _local(limits=EnvelopeLimits(max_plaintext_bytes=3, max_token_bytes=token_bytes))
        self.assertEqual(bounded.decrypt(bounded.encrypt(b"abc")), b"abc")
        with patch.object(AESGCMBackend, "encrypt") as call:
            with self.assertRaises(ValueError):
                bounded.encrypt(b"abcd")
            call.assert_not_called()
        wide_token = broad.encrypt(b"abcd")
        with self.assertRaises(InvalidCiphertextError):
            bounded.decrypt(wide_token)

        narrow_plain = _local(limits=EnvelopeLimits(max_plaintext_bytes=3))
        with self.assertRaises(InvalidCiphertextError):
            narrow_plain.decrypt(wide_token)

        narrow_token = _local(limits=EnvelopeLimits(max_token_bytes=token_bytes - 1))
        with patch.object(AESGCMBackend, "encrypt") as call:
            with self.assertRaises(ValueError):
                narrow_token.encrypt(b"abc")
            call.assert_not_called()

    def test_bounded_input_and_predicted_output_without_dispatch(self) -> None:
        token_limit = len(_local().encrypt(b"x"))
        bounded = _local(limits=EnvelopeLimits(max_batch_items=3, max_batch_bytes=token_limit))

        unlimited = _UnboundedSequence()
        with patch.object(AESGCMBackend, "encrypt") as call:
            with self.assertRaises(BatchOperationError) as count_error:
                bounded.encrypt_many(unlimited)
            self.assertEqual(unlimited.reads, 4)
            self.assertEqual(count_error.exception.indices, ())
            self.assertEqual(count_error.exception.reason, BatchFailureReason.OPERATION_FAILED)
            with self.assertRaises(BatchOperationError) as byte_error:
                bounded.encrypt_many([b"x", b"x"])
            self.assertEqual(byte_error.exception.indices, ())
            self.assertEqual(byte_error.exception.reason, BatchFailureReason.OPERATION_FAILED)
            self.assertEqual(bounded.encrypt_many([]), [])
            call.assert_not_called()
        self.assertEqual(bounded.decrypt_many(bounded.encrypt_many([b"x"])), [b"x"])


class AsyncEnvelopeAdapterTests(unittest.IsolatedAsyncioTestCase):
    async def test_staged_rotation_and_mixed_old_new_duplicate_order(self) -> None:
        old = FernetBackend(Fernet.generate_key())
        new = AESGCMBackend(bytes(range(32)))
        old_ring = KeyringSnapshot(active=_OLD_ROUTE, routes={_OLD_ROUTE: "old"})
        before = EnvelopeBackend(
            keyring=old_ring, backends={"old": old}, policy_id="profile", purpose="notification"
        )
        staged_ring = old_ring.stage(_AES_ROUTE, "new")
        backends = {"old": old, "new": new}
        staged = EnvelopeBackend(
            keyring=staged_ring, backends=backends, policy_id="profile", purpose="notification"
        )
        active = EnvelopeBackend(
            keyring=staged_ring.activate(_AES_ROUTE),
            backends=backends,
            policy_id="profile",
            purpose="notification",
        )
        first = await before.aencrypt(b"\x00\xff")
        second = staged.encrypt(b"old writer")
        fresh = active.encrypt_many([b"new writer", b"", b"new writer"])
        expected = [b"\x00\xff", b"new writer", b"old writer", b"", b"new writer", b"\x00\xff"]
        mixed = [first, fresh[0], second, fresh[1], fresh[2], first]
        self.assertEqual(await active.adecrypt_many(mixed), expected)
        self.assertEqual(staged.decrypt_many(mixed), expected)
        self.assertEqual(before.decrypt(second), b"old writer")
        with self.assertRaises(InvalidCiphertextError):
            before.decrypt(fresh[0])
        self.assertEqual(
            active.decrypt_many(await active.aencrypt_many([b"a", b"", b"a"])), [b"a", b"", b"a"]
        )

    async def test_custom_sequence_is_traversed_once_off_loop(self) -> None:
        adapter = _local()
        loop = asyncio.get_running_loop()
        entered = asyncio.Event()
        custom = _BlockingSequence(loop, entered)
        task = asyncio.create_task(adapter.aencrypt_many(custom))
        try:
            await asyncio.wait_for(entered.wait(), 5)
            self.assertNotEqual(custom.thread, threading.get_ident())
        finally:
            custom.release.set()
        tokens = await task
        self.assertEqual(custom.traversals, 1)
        self.assertEqual(adapter.decrypt_many(tokens), [b"first", b""])

    async def test_cancellation_during_custom_planning_dispatches_nothing(self) -> None:
        adapter = _local()
        loop = asyncio.get_running_loop()
        entered = asyncio.Event()
        custom = _BlockingSequence(loop, entered)
        with patch.object(AESGCMBackend, "aencrypt") as dispatch:
            task = asyncio.create_task(adapter.aencrypt_many(custom))
            try:
                await asyncio.wait_for(entered.wait(), 5)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            finally:
                custom.release.set()
                self.assertTrue(await asyncio.to_thread(custom.finished.wait, 5))
            dispatch.assert_not_called()

    async def test_builtin_list_is_frozen_before_worker_planning(self) -> None:
        inputs = [b"first", b"second"]
        loop = asyncio.get_running_loop()
        entered = asyncio.Event()
        release = threading.Event()
        original = AESGCMBackend._envelope_ciphertext_bound

        def pause(size: int) -> int:
            loop.call_soon_threadsafe(entered.set)
            if not release.wait(5):
                raise AssertionError("Planning stalled.")
            return original(size)

        with patch.object(AESGCMBackend, "_envelope_ciphertext_bound", staticmethod(pause)):
            adapter = _local()
            task = asyncio.create_task(adapter.aencrypt_many(inputs))
            try:
                await asyncio.wait_for(entered.wait(), 5)
                inputs[:] = [b"changed"]
            finally:
                release.set()
            tokens = await task
        self.assertEqual(adapter.decrypt_many(tokens), [b"first", b"second"])
