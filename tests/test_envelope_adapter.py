import asyncio
import threading
import unittest
from collections.abc import Iterator, Sequence
from typing import cast, overload
from unittest.mock import patch

from cryptography.fernet import Fernet

from django_cryptic_fields import BackendRegistry
from django_cryptic_fields._bytes import base_bytes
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


class _BytesValue(bytes):
    pass


class _OverriddenBytes(bytes):
    def __len__(self):
        raise AssertionError("Use the native bytes length.")

    def __getitem__(self, _index):
        raise AssertionError("Use the native bytes buffer.")

    def __bytes__(self):
        raise AssertionError("Use the native bytes buffer.")


class _Impostor:
    @property
    def __class__(self):
        raise AssertionError("Never invoke an application object's __class__ property.")


class EnvelopeAdapterTests(unittest.TestCase):
    def test_local_routes_read_actual_bytes_directly_as_well_as_in_envelopes(self) -> None:
        for backend in (AESGCMBackend(bytes(range(32))), FernetBackend(Fernet.generate_key())):
            with self.subTest(backend=type(backend).__name__):
                token = backend.encrypt(_OverriddenBytes(b"sample"))
                self.assertEqual(backend.decrypt(_OverriddenBytes(token)), b"sample")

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
    async def test_bytes_subclasses_keep_the_native_buffer_in_the_public_api(self) -> None:
        direct = _local()
        registry = BackendRegistry({"envelope": direct}, default="envelope")
        for api in (direct, registry):
            for cls in (_BytesValue, _OverriddenBytes):
                value = cls(b"\x00\xff")
                with self.subTest(api=type(api), subclass=cls, mode="sync"):
                    self.assertEqual(api.decrypt(cls(api.encrypt(value))), b"\x00\xff")
                with self.subTest(api=type(api), subclass=cls, mode="async"):
                    self.assertEqual(
                        await api.adecrypt(cls(await api.aencrypt(value))), b"\x00\xff"
                    )
                with self.subTest(api=type(api), subclass=cls, mode="sync batch"):
                    tokens = api.encrypt_many([value, b""])
                    self.assertEqual(
                        api.decrypt_many([cls(token) for token in tokens]), [b"\x00\xff", b""]
                    )
                with self.subTest(api=type(api), subclass=cls, mode="async batch"):
                    tokens = await api.aencrypt_many([value, b""])
                    self.assertEqual(
                        await api.adecrypt_many([cls(token) for token in tokens]),
                        [b"\x00\xff", b""],
                    )

    async def test_subclass_size_and_batch_limits_precede_buffer_normalization(self) -> None:
        broad = _local()
        exact = _OverriddenBytes(broad.encrypt(b"abc"))
        over = _OverriddenBytes(broad.encrypt(b"abcd"))
        token_size = bytes.__len__(exact)
        reader = _local(
            limits=EnvelopeLimits(
                max_plaintext_bytes=3,
                max_token_bytes=token_size,
                max_batch_bytes=2 * token_size - 1,
            )
        )
        small, large = _OverriddenBytes(b"abc"), _OverriddenBytes(b"abcd")
        with (
            patch("django_cryptic_fields._envelope.base_bytes") as normalize,
            patch.object(AESGCMBackend, "encrypt") as encrypt,
            patch.object(AESGCMBackend, "decrypt") as decrypt,
        ):
            with self.assertRaises(ValueError):
                reader.encrypt(large)
            with self.assertRaises(ValueError):
                await reader.aencrypt(large)
            with self.assertRaises(InvalidCiphertextError):
                reader.decrypt(over)
            with self.assertRaises(InvalidCiphertextError):
                await reader.adecrypt(over)
            for values, sync, async_, indices, reason in (
                (
                    [small, large],
                    reader.encrypt_many,
                    reader.aencrypt_many,
                    (1,),
                    BatchFailureReason.OPERATION_FAILED,
                ),
                (
                    [small, small],
                    reader.encrypt_many,
                    reader.aencrypt_many,
                    (),
                    BatchFailureReason.OPERATION_FAILED,
                ),
                (
                    [exact, over],
                    reader.decrypt_many,
                    reader.adecrypt_many,
                    (1,),
                    BatchFailureReason.INVALID_CIPHERTEXT,
                ),
                (
                    [exact, exact],
                    reader.decrypt_many,
                    reader.adecrypt_many,
                    (),
                    BatchFailureReason.OPERATION_FAILED,
                ),
            ):
                with self.assertRaises(BatchOperationError) as failed:
                    sync(values)
                self.assertEqual(
                    (failed.exception.indices, failed.exception.reason), (indices, reason)
                )
                with self.assertRaises(BatchOperationError) as failed:
                    await async_(values)
                self.assertEqual(
                    (failed.exception.indices, failed.exception.reason), (indices, reason)
                )
            normalize.assert_not_called()
            encrypt.assert_not_called()
            decrypt.assert_not_called()

    async def test_async_subclass_normalization_is_off_loop_after_snapshot(self) -> None:
        adapter = _local()
        threads = []

        def observe(value: bytes) -> bytes:
            if type(value) is not bytes:
                threads.append(threading.get_ident())
            return base_bytes(value)

        with patch("django_cryptic_fields._envelope.base_bytes", side_effect=observe):
            (token,) = await adapter.aencrypt_many([_OverriddenBytes(b"x")])
            self.assertEqual(await adapter.adecrypt_many([_OverriddenBytes(token)]), [b"x"])
        self.assertEqual(len(threads), 2)
        self.assertNotIn(threading.get_ident(), threads)

    async def test_nonbytes_are_rejected_without_coercion_or_class_property(self) -> None:
        adapter = _local()
        for bad in (bytearray(b"x"), memoryview(b"x"), "not bytes", _Impostor()):
            value = cast(bytes, bad)
            with self.subTest(kind=type(bad)):
                for operation in (adapter.encrypt, adapter.decrypt):
                    with self.assertRaises(TypeError):
                        operation(value)
                for operation in (adapter.aencrypt, adapter.adecrypt):
                    with self.assertRaises(TypeError):
                        await operation(value)
                for operation in (adapter.encrypt_many, adapter.decrypt_many):
                    with self.assertRaises(TypeError):
                        operation([b"x", value])
                for operation in (adapter.aencrypt_many, adapter.adecrypt_many):
                    with self.assertRaises(TypeError):
                        await operation([b"x", value])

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
