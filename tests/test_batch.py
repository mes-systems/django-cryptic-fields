import asyncio
import pickle
import threading
import traceback
import unittest
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock

from cryptography.fernet import Fernet

from django_cryptic_fields import (
    BackendRegistry,
    BatchFailureReason,
    BatchOperationError,
    ConfigurationError,
    FernetBackend,
    InvalidCiphertextError,
    RetryableTransportError,
)

_PRIVATE = "synthetic-private-diagnostic"


class Scalar:
    def __init__(self) -> None:
        self.encrypted: list[bytes] = []
        self.decrypted: list[bytes] = []

    def encrypt(self, plaintext: bytes) -> bytes:
        self.encrypted.append(plaintext)
        return b":" + plaintext

    def decrypt(self, ciphertext: bytes) -> bytes:
        self.decrypted.append(ciphertext)
        if not ciphertext.startswith(b":"):
            raise InvalidCiphertextError(_PRIVATE)
        return ciphertext[1:]


class AsyncBatchOnly(Scalar):
    """Async batch capability without a native synchronous batch pair."""

    def __init__(self) -> None:
        super().__init__()
        self.sent: list[tuple[str, tuple[bytes, ...]]] = []

    async def aencrypt(self, plaintext: bytes) -> bytes:
        raise AssertionError("Native async batch must not call scalar encryption.")

    async def adecrypt(self, ciphertext: bytes) -> bytes:
        raise AssertionError("Native async batch must not call scalar decryption.")

    async def aencrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
        self.sent.append(("encrypt", tuple(plaintexts)))
        return [b":" + value for value in plaintexts]

    async def adecrypt_many(self, ciphertexts: Sequence[bytes]) -> list[bytes]:
        self.sent.append(("decrypt", tuple(ciphertexts)))
        return [value[1:] for value in ciphertexts]


class SyncBatchOnly(Scalar):
    """Native synchronous batches must share the sync-only routing lock."""

    def __init__(self) -> None:
        super().__init__()
        self.sent: list[tuple[str, tuple[bytes, ...], int]] = []

    def encrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
        self.sent.append(("encrypt", tuple(plaintexts), threading.get_ident()))
        return [b":" + value for value in plaintexts]

    def decrypt_many(self, ciphertexts: Sequence[bytes]) -> list[bytes]:
        self.sent.append(("decrypt", tuple(ciphertexts), threading.get_ident()))
        return [value[1:] for value in ciphertexts]


def diagnostic(error: BatchOperationError) -> str:
    return str(error) + repr(error) + "".join(traceback.format_exception(error))


class RegistryBatchTests(unittest.IsolatedAsyncioTestCase):
    async def test_local_fallback_roundtrips_with_scalar_both_directions(self) -> None:
        default = Scalar()
        registry = BackendRegistry(
            {"default": default, "local": FernetBackend(Fernet.generate_key())}, default="default"
        )
        values = [b"", b"\x00\xff", b"", b"example"]
        written_sync = registry.encrypt_many(values, backend="local")
        self.assertEqual(await registry.adecrypt_many(written_sync, backend="local"), values)
        self.assertEqual(
            [await registry.adecrypt(token, backend="local") for token in written_sync], values
        )
        written_async = await registry.aencrypt_many(values, backend="local")
        self.assertEqual(registry.decrypt_many(written_async, backend="local"), values)
        self.assertEqual(
            [registry.decrypt(token, backend="local") for token in written_async], values
        )
        self.assertEqual(default.encrypted, [])
        self.assertEqual(default.decrypted, [])

    async def test_sync_and_async_batch_capabilities_are_independent(self) -> None:
        sync, async_ = SyncBatchOnly(), AsyncBatchOnly()
        registry = BackendRegistry({"sync": sync, "async": async_, "alias": sync}, default="async")
        values = [b"A", b"", b"A", b"B"]
        self.assertEqual(await registry.aencrypt_many(values), [b":A", b":", b":A", b":B"])
        self.assertEqual(await registry.adecrypt_many([b":A", b":", b":A", b":B"]), values)
        self.assertEqual(
            async_.sent, [("encrypt", tuple(values)), ("decrypt", (b":A", b":", b":A", b":B"))]
        )
        self.assertEqual(async_.encrypted, [])
        self.assertEqual(registry.encrypt_many(values), [b":A", b":", b":A", b":B"])
        self.assertEqual(async_.encrypted, values)
        self.assertEqual(registry.encrypt_many(values, backend="sync"), [b":A", b":", b":A", b":B"])
        self.assertEqual(
            await registry.adecrypt_many([b":A", b":", b":A", b":B"], backend="alias"), values
        )
        self.assertEqual([row[0] for row in sync.sent], ["encrypt", "decrypt"])
        self.assertNotEqual(sync.sent[1][2], threading.get_ident(), "async adapter must offload")
        self.assertEqual(sync.encrypted, [])
        self.assertEqual(sync.decrypted, [])

    async def test_whole_input_validation_and_empty_batches_dispatch_nothing(self) -> None:
        board = SyncBatchOnly()
        registry = BackendRegistry({"b": board}, default="b")
        self.assertEqual(registry.encrypt_many([]), [])
        self.assertEqual(registry.decrypt_many([]), [])
        self.assertEqual(await registry.aencrypt_many([]), [])
        self.assertEqual(await registry.adecrypt_many([]), [])
        with self.assertRaises(ConfigurationError):
            registry.encrypt_many([], backend="missing")
        with self.assertRaisesRegex(TypeError, "index 1") as caught:
            await registry.aencrypt_many([b"first", _PRIVATE])  # ty: ignore[invalid-argument-type]
        self.assertNotIn(_PRIVATE, str(caught.exception))
        with self.assertRaises(TypeError):
            registry.encrypt_many(b"")
        self.assertEqual(board.sent, [])
        self.assertEqual(board.encrypted, [])
        self.assertEqual(board.decrypted, [])

    async def test_bytes_subclasses_but_not_bytes_proxies_are_dispatched(self) -> None:
        class Payload(bytes):
            pass

        backend = Scalar()
        registry = BackendRegistry({"v": backend}, default="v")
        impostor = Mock(spec=bytes)
        with self.assertRaisesRegex(TypeError, "index 1"):
            registry.encrypt_many([b"first", impostor])
        with self.assertRaisesRegex(TypeError, "index 1"):
            await registry.aencrypt_many([b"first", impostor])
        with self.assertRaises(TypeError):
            registry.encrypt(impostor)
        with self.assertRaises(TypeError):
            await registry.adecrypt(impostor)
        self.assertEqual((backend.encrypted, backend.decrypted), ([], []))
        self.assertEqual(registry.encrypt_many([Payload(b"ok")]), [b":ok"])

    async def test_scalar_error_redacted_original_index_and_no_later_dispatch(self) -> None:
        backend = Scalar()
        registry = BackendRegistry({"v": backend}, default="v")
        inputs = [b":first", _PRIVATE.encode(), b":untouched"]
        for run_sync in (True, False):
            with self.subTest(sync=run_sync):
                backend.decrypted.clear()
                with self.assertRaises(BatchOperationError) as caught:
                    if run_sync:
                        registry.decrypt_many(inputs)
                    else:
                        await registry.adecrypt_many(inputs)
                self.assertEqual(caught.exception.indices, (1,))
                self.assertEqual(caught.exception.reason, BatchFailureReason.INVALID_CIPHERTEXT)
                self.assertEqual(backend.decrypted, inputs[:2])
                self.assertNotIn(_PRIVATE, diagnostic(caught.exception))
        # The single-element interface keeps its existing exception semantics.
        with self.assertRaises(InvalidCiphertextError):
            registry.decrypt(inputs[1])

    async def test_public_batch_subclasses_keep_results_and_safe_diagnostics(self) -> None:
        class Rows(list[bytes]):
            pass

        class VendorBatchError(BatchOperationError):
            pass

        class Vendor(SyncBatchOnly):
            def encrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
                return Rows(b":" + value for value in plaintexts)

            def decrypt_many(self, ciphertexts: Sequence[bytes]) -> list[bytes]:
                error = VendorBatchError((1,), reason=BatchFailureReason.INVALID_CIPHERTEXT)
                error.args = (_PRIVATE,)
                raise error from ValueError(_PRIVATE)

        registry = BackendRegistry({"v": Vendor()}, default="v")
        inputs = [b"a", b"b", b"a"]
        for native_async in (False, True):
            with self.subTest(native_async=native_async):
                result = (
                    await registry.aencrypt_many(inputs)
                    if native_async
                    else registry.encrypt_many(inputs)
                )
                self.assertIs(type(result), list)
                self.assertEqual(result, [b":a", b":b", b":a"])
                with self.assertRaises(BatchOperationError) as caught:
                    if native_async:
                        await registry.adecrypt_many(result)
                    else:
                        registry.decrypt_many(result)
                error = caught.exception
                self.assertIs(type(error), BatchOperationError)
                self.assertEqual(error.indices, (1,))
                self.assertIs(error.reason, BatchFailureReason.INVALID_CIPHERTEXT)
                self.assertIsNone(error.__context__)
                self.assertNotIn(_PRIVATE, diagnostic(error))

    async def test_foreign_exception_classification_ignores_class_property(self):
        class Failure(Exception):
            @property
            def __class__(self):
                raise AssertionError("Do not invoke provider class property")

        class TypedFailure(RetryableTransportError):
            @property
            def __class__(self):
                raise AssertionError("Do not invoke provider class property")

        class Native(SyncBatchOnly):
            def encrypt_many(self, plaintexts):
                raise failure

            async def aencrypt(self, plaintext):
                return plaintext

            async def adecrypt(self, ciphertext):
                return ciphertext

            async def aencrypt_many(self, plaintexts):
                raise failure

            async def adecrypt_many(self, ciphertexts):
                raise failure

        class Wrapped(SyncBatchOnly):
            def encrypt_many(self, plaintexts):
                raise failure

        for failure, reason in (
            (Failure(_PRIVATE), BatchFailureReason.OPERATION_FAILED),
            (TypedFailure(_PRIVATE), BatchFailureReason.RETRYABLE_TRANSPORT),
        ):
            for backend in (Native(), Wrapped()):
                with self.subTest(failure=type(failure), backend=type(backend)):
                    registry = BackendRegistry({"v": backend}, default="v")
                    with self.assertRaises(BatchOperationError) as failed:
                        registry.encrypt_many([b"item"])
                    self.assertIs(failed.exception.reason, reason)
                    self.assertEqual(failed.exception.indices, ())
                    self.assertIsNone(failed.exception.__context__)
                    with self.assertRaises(BatchOperationError) as failed:
                        await registry.aencrypt_many([b"item"])
                    self.assertIs(failed.exception.reason, reason)
                    self.assertEqual(failed.exception.indices, ())
                    self.assertIsNone(failed.exception.__context__)

    async def test_native_error_indices_retry_category_and_redaction_no_fallback(self) -> None:
        class FailedNative(AsyncBatchOnly):
            async def aencrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
                self.sent.append(("encrypt", tuple(plaintexts)))
                try:
                    raise RetryableTransportError(_PRIVATE)
                except RetryableTransportError as exc:
                    error = BatchOperationError((2,), reason=BatchFailureReason.RETRYABLE_TRANSPORT)
                    error.args = (_PRIVATE,)  # Foreign diagnostic must never be reused.
                    raise error from exc

        backend = FailedNative()
        registry = BackendRegistry({"v": backend}, default="v")
        values = [b"a", b"b", b"c", b"untouched"]
        with self.assertRaises(BatchOperationError) as caught:
            await registry.aencrypt_many(values)
        self.assertEqual(caught.exception.indices, (2,))
        self.assertEqual(caught.exception.reason, BatchFailureReason.RETRYABLE_TRANSPORT)
        self.assertNotIn(_PRIVATE, diagnostic(caught.exception))
        self.assertEqual(backend.sent, [("encrypt", tuple(values))])
        self.assertEqual(backend.encrypted, [])

    async def test_native_failure_without_evidence_does_not_invent_indices(self) -> None:
        class PlanningTimeout(AsyncBatchOnly):
            async def aencrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
                raise BatchOperationError((), reason=BatchFailureReason.RETRYABLE_TRANSPORT)

        class UnknownDispatch(AsyncBatchOnly):
            async def aencrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
                self.sent.append(("encrypt", tuple(plaintexts[:2])))
                raise RetryableTransportError(_PRIVATE)

        inputs = [b"a", b"b", b"c"]
        for backend, sent in (
            (PlanningTimeout(), []),
            (UnknownDispatch(), [("encrypt", (b"a", b"b"))]),
        ):
            with self.subTest(backend=type(backend).__name__):
                registry = BackendRegistry({"v": backend}, default="v")
                with self.assertRaises(BatchOperationError) as caught:
                    await registry.aencrypt_many(inputs)
                self.assertEqual(caught.exception.indices, ())
                self.assertEqual(caught.exception.reason, BatchFailureReason.RETRYABLE_TRANSPORT)
                self.assertNotIn(_PRIVATE, diagnostic(caught.exception))
                self.assertEqual(backend.sent, sent)
                self.assertEqual(backend.encrypted, [])

    def test_native_wrong_length_and_wrong_item_are_not_success(self) -> None:
        class MalformedNative(SyncBatchOnly):
            def __init__(self, value: list[bytes]) -> None:
                super().__init__()
                self.response = value

            def encrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
                self.sent.append(("encrypt", tuple(plaintexts), threading.get_ident()))
                return self.response

        malformed: list[bytes] = [b"first", _PRIVATE]  # ty: ignore[invalid-assignment]
        for response, affected in (
            ([b"truncated"], (0, 1)),
            (malformed, (1,)),
            (Mock(spec=list), (0, 1)),
            ([b"first", Mock(spec=bytes)], (1,)),
        ):
            with self.subTest(affected=affected):
                backend = MalformedNative(response)
                registry = BackendRegistry({"v": backend}, default="v")
                with self.assertRaises(BatchOperationError) as caught:
                    registry.encrypt_many([b"a", b"b"])
                self.assertEqual(caught.exception.indices, affected)
                self.assertEqual(caught.exception.reason, BatchFailureReason.INVALID_RESULT)
                self.assertNotIn(_PRIVATE, diagnostic(caught.exception))
                self.assertEqual(backend.encrypted, [])
                self.assertEqual(len(backend.sent), 1)

    async def test_offloaded_scalar_cancel_drains_first_and_never_starts_later_rows(self) -> None:
        loop = asyncio.get_running_loop()
        entered = asyncio.Event()
        release = threading.Event()

        class Blocking(Scalar):
            def encrypt(self, plaintext: bytes) -> bytes:
                if plaintext == b"first":
                    loop.call_soon_threadsafe(entered.set)
                    if not release.wait(5):
                        raise RuntimeError("test in-flight item was not released")
                return super().encrypt(plaintext)

        backend = Blocking()
        registry = BackendRegistry({"v": backend, "alias": backend, "other": Scalar()}, default="v")
        batch = asyncio.create_task(registry.aencrypt_many([b"first", b"later"]))
        try:
            await asyncio.wait_for(entered.wait(), 5)
            self.assertEqual(
                await asyncio.wait_for(registry.aencrypt_many([b"free"], backend="other"), 5),
                [b":free"],
            )
            batch.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(batch, 5)
        finally:
            release.set()
        # The alias uses the same gate: waiting here proves first returned
        # without requiring a sleep or a private implementation hook.
        self.assertEqual(await registry.aencrypt(b"after", backend="alias"), b":after")
        self.assertEqual(backend.encrypted, [b"first", b"after"])

    async def test_native_receives_a_snapshot_not_mutating_callers_sequence(self) -> None:
        entered = asyncio.Event()
        release = asyncio.Event()

        class Deferred(AsyncBatchOnly):
            async def aencrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
                entered.set()
                await release.wait()
                return await super().aencrypt_many(plaintexts)

        registry = BackendRegistry({"v": Deferred()}, default="v")
        input_list = [b"a", b"x", b"a"]
        task = asyncio.create_task(registry.aencrypt_many(input_list))
        try:
            await asyncio.wait_for(entered.wait(), 5)
            input_list[:] = [b"new"]
        finally:
            release.set()
        self.assertEqual(await asyncio.wait_for(task, 5), [b":a", b":x", b":a"])

    async def test_sync_native_batch_is_not_replayed_after_worker_cancellation(self) -> None:
        loop = asyncio.get_running_loop()
        entered = asyncio.Event()
        release = threading.Event()

        class BlockingBatch(SyncBatchOnly):
            def encrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
                loop.call_soon_threadsafe(entered.set)
                if not release.wait(5):
                    raise RuntimeError("test in-flight batch was not released")
                return super().encrypt_many(plaintexts)

        backend = BlockingBatch()
        registry = BackendRegistry({"work": backend, "same": backend}, default="work")
        task = asyncio.create_task(registry.aencrypt_many([b"a", b"b"]))
        try:
            await asyncio.wait_for(entered.wait(), 5)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(task, 5)
        finally:
            release.set()
        self.assertEqual(await registry.aencrypt(b"after", backend="same"), b":after")
        self.assertEqual([row[:2] for row in backend.sent], [("encrypt", (b"a", b"b"))])
        self.assertEqual(backend.encrypted, [b"after"])

    async def test_sync_native_result_is_copied_before_a_sync_alias_reuses_it(self) -> None:
        loop = asyncio.get_running_loop()
        first_worker_finished = threading.Event()
        second: asyncio.Future[list[bytes]] = loop.create_future()

        class ReusesResult(SyncBatchOnly):
            def __init__(self) -> None:
                super().__init__()
                self.buffer: list[bytes] = []

            def encrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
                self.buffer[:] = [b":" + value for value in plaintexts]
                if tuple(plaintexts) == (b"first",):
                    loop.call_soon_threadsafe(use_alias_before_resume)
                    # This runs only after the current worker returns.
                    executor.submit(first_worker_finished.set)
                return self.buffer

        backend = ReusesResult()
        registry = BackendRegistry({"v": backend, "alias": backend}, default="v")

        def use_alias_before_resume() -> None:
            try:
                if not first_worker_finished.wait(5):
                    raise AssertionError("first request did not release its worker")
                second.set_result(registry.encrypt_many([b"second"], backend="alias"))
            except (AssertionError, BatchOperationError, RuntimeError) as exc:
                second.set_exception(exc)

        with ThreadPoolExecutor(max_workers=1) as executor:
            loop.set_default_executor(executor)
            first = await asyncio.wait_for(registry.aencrypt_many([b"first"]), 5)
            self.assertEqual(await asyncio.wait_for(second, 5), [b":second"])
        self.assertEqual(first, [b":first"])
        self.assertIsNot(first, backend.buffer)

    def test_only_real_failure_reasons_reach_batch_diagnostics(self) -> None:
        proxy = Mock(spec=BatchFailureReason)
        with self.assertRaises(TypeError):
            BatchOperationError((), reason=proxy)

        class Misclassified(SyncBatchOnly):
            def encrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
                failure = BatchOperationError((0,))
                failure.reason = proxy
                raise failure

        registry = BackendRegistry({"v": Misclassified()}, default="v")
        with self.assertRaises(BatchOperationError) as failed:
            registry.encrypt_many([b"first"])
        self.assertIs(failed.exception.reason, BatchFailureReason.INVALID_RESULT)
        self.assertEqual(failed.exception.indices, ())

    def test_batch_diagnostics_pickle_only_public_index_and_reason(self) -> None:
        for indices in ((), (3, 5)):
            with self.subTest(indices=indices):
                original = BatchOperationError(
                    indices, reason=BatchFailureReason.RETRYABLE_TRANSPORT
                )
                original.args = (_PRIVATE,)  # Non-contract prose must not be transported.
                original.__cause__ = RuntimeError(_PRIVATE)
                encoded = pickle.dumps(original)
                self.assertNotIn(_PRIVATE.encode(), encoded)
                copy = pickle.loads(encoded)  # Only bytes generated in this test.
                self.assertIsInstance(copy, BatchOperationError)
                self.assertEqual(copy.indices, indices)
                self.assertIs(copy.reason, BatchFailureReason.RETRYABLE_TRANSPORT)
                self.assertNotIn(_PRIVATE, diagnostic(copy))
