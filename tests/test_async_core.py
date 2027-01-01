import asyncio
import os
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from cryptography.fernet import Fernet

from django_cryptic_fields import (
    BackendRegistry,
    BackendUnavailableError,
    ConfigurationError,
    FernetBackend,
    InvalidCiphertextError,
    RetryableTransportError,
)


class SyncOnly:
    def __init__(self) -> None:
        self.cipher = FernetBackend(Fernet.generate_key())

    def encrypt(self, plaintext: bytes) -> bytes:
        return self.cipher.encrypt(plaintext)

    def decrypt(self, ciphertext: bytes) -> bytes:
        return self.cipher.decrypt(ciphertext)


class FailingNative(SyncOnly):
    def encrypt(self, plaintext: bytes) -> bytes:
        raise AssertionError("Native async failure must not retry the sync operation")

    def decrypt(self, ciphertext: bytes) -> bytes:
        raise AssertionError("Native async failure must not retry the sync operation")

    async def aencrypt(self, plaintext: bytes) -> bytes:
        raise RetryableTransportError("Backend unavailable.")

    async def adecrypt(self, ciphertext: bytes) -> bytes:
        raise InvalidCiphertextError("Invalid ciphertext.")


class ObservedExecutor(ThreadPoolExecutor):
    def __init__(self) -> None:
        super().__init__(max_workers=1)
        self.submitted = asyncio.Event()

    def submit(self, fn, /, *args, **kwargs):
        future = super().submit(fn, *args, **kwargs)
        self.submitted.set()
        return future


class AsyncBackendRegistryTests(unittest.IsolatedAsyncioTestCase):
    async def test_native_and_sync_only_interoperate_in_both_directions(self):
        local = FernetBackend(Fernet.generate_key())
        extension = SyncOnly()
        registry = BackendRegistry({"local": local, "other": extension}, default="local")
        for backend in (None, "other"):
            for value in (b"", b"\x00\xff", b"vault:v1:ordinary-plaintext"):
                with self.subTest(backend=backend, value=value):
                    token = await registry.aencrypt(value, backend=backend)
                    self.assertEqual(registry.decrypt(token, backend=backend), value)
                    other = "other" if backend is None else "local"
                    with self.assertRaises(InvalidCiphertextError):
                        await registry.adecrypt(token, backend=other)
                    self.assertEqual(
                        await registry.adecrypt(
                            registry.encrypt(value, backend=backend), backend=backend
                        ),
                        value,
                    )

    async def test_scalar_results_must_be_real_bytes_in_all_dispatch_modes(self):
        class Payload(bytes):
            pass

        class SyncProvider:
            def __init__(self, value):
                self.value = value

            def encrypt(self, plaintext):
                return self.value

            def decrypt(self, ciphertext):
                return self.value

        class NativeProvider(SyncProvider):
            async def aencrypt(self, plaintext):
                return self.value

            async def adecrypt(self, ciphertext):
                return self.value

        for provider in [SyncProvider, NativeProvider]:
            for invalid in [bytearray(b"private-sample"), None]:
                with self.subTest(provider=provider.__name__, invalid=type(invalid)):
                    backend = provider(invalid)
                    registry = BackendRegistry({"v": backend}, default="v")
                    for call in (registry.encrypt, registry.decrypt):
                        with self.assertRaises(BackendUnavailableError) as failed:
                            call(b"sample")
                        self.assertNotIn("private-sample", str(failed.exception))
                    for async_call in (registry.aencrypt, registry.adecrypt):
                        with self.assertRaises(BackendUnavailableError):
                            await async_call(b"sample")
                    backend.value = Payload(b"valid")
                    self.assertIs(registry.encrypt(b"sample"), backend.value)
                    self.assertIs(await registry.adecrypt(b"sample"), backend.value)

    async def test_native_errors_are_not_retried_on_sync_or_another_backend(self):
        good = SyncOnly()
        registry = BackendRegistry({"local": good, "remote": FailingNative()}, default="remote")
        with self.assertRaisesRegex(RetryableTransportError, r"^Backend unavailable\.$"):
            await registry.aencrypt(b"payload")
        with self.assertRaisesRegex(InvalidCiphertextError, r"^Invalid ciphertext\.$"):
            await registry.adecrypt(good.encrypt(b"payload"), backend="remote")

    async def test_async_validates_bytes_and_backend_just_like_sync(self):
        registry = BackendRegistry({"default": SyncOnly()}, default="default")
        for method, message in (
            (registry.aencrypt, "Plaintext must be bytes."),
            (registry.adecrypt, "Ciphertext must be bytes."),
        ):
            for value in (None, "do-not-echo", bytearray(), memoryview(b"")):
                with self.subTest(type=type(value)), self.assertRaises(TypeError) as raised:
                    await method(value, backend="invalid name")  # ty: ignore[invalid-argument-type]
                self.assertEqual(str(raised.exception), message)
            with self.assertRaisesRegex(
                ConfigurationError, r"^The requested backend is not configured\.$"
            ):
                await method(b"data", backend="unknown")

    async def test_cancelled_waiter_never_dispatches_and_does_not_starve_executor(self):
        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(max_workers=2))
        entered = asyncio.Event()
        release = threading.Event()
        dispatched: list[bytes] = []

        class SerialBackend(SyncOnly):
            def encrypt(self, plaintext: bytes) -> bytes:
                dispatched.append(plaintext)
                if plaintext == b"first":
                    loop.call_soon_threadsafe(entered.set)
                    if not release.wait(10):
                        raise AssertionError("Admission test did not release first operation")
                return super().encrypt(plaintext)

        extension = SerialBackend()
        registry = BackendRegistry(
            {"default": extension, "alias": extension, "unrelated": SyncOnly()}, default="default"
        )
        running = asyncio.create_task(registry.aencrypt(b"first"))
        waiters: list[asyncio.Task[bytes]] = []

        async def submit(value: bytes) -> asyncio.Task[bytes]:
            queued = asyncio.Event()

            async def call() -> bytes:
                queued.set()
                return await registry.aencrypt(value, backend="alias")

            task = asyncio.create_task(call())
            waiters.append(task)
            # call() continues directly to the first suspension point before
            # this coroutine can run again.
            await asyncio.wait_for(queued.wait(), 5)
            return task

        try:
            await asyncio.wait_for(entered.wait(), 5)
            cancelled = await submit(b"cancelled")
            second = await submit(b"second")
            third = await submit(b"third")
            cancelled.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await cancelled
            token = await asyncio.wait_for(
                registry.aencrypt(b"independent", backend="unrelated"), 5
            )
            self.assertEqual(registry.decrypt(token, backend="unrelated"), b"independent")
            self.assertEqual(dispatched, [b"first"])
        finally:
            release.set()
            await asyncio.wait_for(asyncio.gather(running, *waiters, return_exceptions=True), 5)
        self.assertEqual(
            [registry.decrypt(task.result()) for task in (running, second, third)],
            [b"first", b"second", b"third"],
        )
        self.assertEqual(dispatched, [b"first", b"second", b"third"])

    async def test_cancelled_admission_in_a_busy_executor_leaves_no_stranded_reservation(self):
        loop = asyncio.get_running_loop()
        executor = ObservedExecutor()
        loop.set_default_executor(executor)
        release = threading.Event()
        dispatched: list[bytes] = []

        class RecordingBackend(SyncOnly):
            def encrypt(self, plaintext: bytes) -> bytes:
                dispatched.append(plaintext)
                return super().encrypt(plaintext)

        registry = BackendRegistry({"backend": RecordingBackend()}, default="backend")
        blocker = loop.run_in_executor(None, release.wait, 10)
        executor.submitted.clear()
        queued = asyncio.create_task(registry.aencrypt(b"not dispatched"))
        try:
            await asyncio.wait_for(executor.submitted.wait(), 5)
            queued.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await queued
        finally:
            release.set()
            await blocker
        token = await asyncio.wait_for(registry.aencrypt(b"replacement"), 5)
        self.assertEqual(registry.decrypt(token), b"replacement")
        self.assertEqual(dispatched, [b"replacement"])

    async def test_sync_caller_in_the_only_worker_overtakes_unclaimed_offer(self):
        loop = asyncio.get_running_loop()
        executor = ObservedExecutor()
        loop.set_default_executor(executor)
        start_sync = threading.Event()
        dispatches: list[bytes] = []

        class RecordingBackend(SyncOnly):
            def encrypt(self, plaintext: bytes) -> bytes:
                dispatches.append(plaintext)
                return super().encrypt(plaintext)

        extension = RecordingBackend()
        registry = BackendRegistry({"backend": extension, "alias": extension}, default="backend")

        def sync_user() -> bytes:
            if not start_sync.wait(10):
                raise AssertionError("Async contender did not submit its worker")
            return registry.encrypt(b"sync", backend="alias")

        occupied = loop.run_in_executor(None, sync_user)
        executor.submitted.clear()
        async_user = asyncio.create_task(registry.aencrypt(b"async"))
        try:
            await asyncio.wait_for(executor.submitted.wait(), 5)
            start_sync.set()
            sync_result = await asyncio.wait_for(asyncio.shield(occupied), 5)
            async_result = await asyncio.wait_for(asyncio.shield(async_user), 5)
        finally:
            # A regression must fail rather than deadlocking executor tearDown.
            async_user.cancel()
            start_sync.set()
            await asyncio.wait_for(asyncio.gather(async_user, occupied, return_exceptions=True), 5)
        self.assertEqual(registry.decrypt(sync_result), b"sync")
        self.assertEqual(registry.decrypt(async_result), b"async")
        self.assertEqual(dispatches, [b"sync", b"async"])

    async def test_deferred_async_worker_does_not_release_sync_ownership(self):
        loop = asyncio.get_running_loop()
        executor = ObservedExecutor()
        loop.set_default_executor(executor)
        start_worker, release_sync = threading.Event(), threading.Event()
        sync_running = asyncio.Event()
        dispatched: list[bytes] = []

        class HeldSyncBackend(SyncOnly):
            def encrypt(self, plaintext: bytes) -> bytes:
                dispatched.append(plaintext)
                if plaintext == b"sync":
                    loop.call_soon_threadsafe(sync_running.set)
                    if not release_sync.wait(10):
                        raise AssertionError("Sync user was not released")
                return super().encrypt(plaintext)

        extension = HeldSyncBackend()
        registry = BackendRegistry({"backend": extension, "alias": extension}, default="backend")
        blocker = loop.run_in_executor(None, start_worker.wait, 10)
        executor.submitted.clear()
        waiting = asyncio.create_task(registry.aencrypt(b"older async"))
        with ThreadPoolExecutor(max_workers=1) as sync_executor:
            try:
                await asyncio.wait_for(executor.submitted.wait(), 5)
                sync = loop.run_in_executor(sync_executor, registry.encrypt, b"sync")
                await asyncio.wait_for(sync_running.wait(), 5)
                start_worker.set()
                # Run behind the older offer on the only worker. This can only
                # finish while sync is held if that offer did not wait in the pool.
                await asyncio.wait_for(loop.run_in_executor(None, lambda: None), 5)
                waiting.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await waiting
                self.assertEqual(dispatched, [b"sync"])
            finally:
                waiting.cancel()
                start_worker.set()
                release_sync.set()
                await asyncio.gather(waiting, blocker, return_exceptions=True)
            self.assertEqual(registry.decrypt(await asyncio.wait_for(sync, 5)), b"sync")
        next_token = await asyncio.wait_for(registry.aencrypt(b"new async", backend="alias"), 5)
        self.assertEqual(registry.decrypt(next_token), b"new async")
        self.assertEqual(dispatched, [b"sync", b"new async"])

    async def test_cancelled_thread_call_finishes_without_blocking_the_event_loop(self):
        loop = asyncio.get_running_loop()
        entered, finished = asyncio.Event(), asyncio.Event()
        release, inside = threading.Event(), threading.Event()

        class HeldSyncBackend(SyncOnly):
            def encrypt(self, plaintext: bytes) -> bytes:
                inside.set()
                loop.call_soon_threadsafe(entered.set)
                try:
                    if not release.wait(5):
                        raise AssertionError("The event loop could not release the worker")
                    return super().encrypt(plaintext)
                finally:
                    inside.clear()
                    loop.call_soon_threadsafe(finished.set)

            def decrypt(self, ciphertext: bytes) -> bytes:
                if inside.is_set():
                    raise AssertionError("Cancellation released the gate while encrypt was running")
                return super().decrypt(ciphertext)

        held = HeldSyncBackend()
        registry = BackendRegistry(
            {"main": held, "alias": held, "other": SyncOnly()}, default="main"
        )
        previous = held.cipher.encrypt(b"previous")
        attempted = asyncio.Event()

        def read_alias():
            loop.call_soon_threadsafe(attempted.set)
            return registry.decrypt(previous, backend="alias")

        worker = asyncio.create_task(registry.aencrypt(b"payload", backend="alias"))
        try:
            # This coroutine must make progress while the worker is still held.
            # The timeouts are deadlock guards, not latency assertions.
            await asyncio.wait_for(entered.wait(), 5)
            self.assertFalse(finished.is_set())
            worker.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await worker
            self.assertFalse(finished.is_set())
            # A sync caller uses the other alias while a different backend can
            # still make progress. Neither task is needed to release the gate.
            alias = asyncio.create_task(asyncio.to_thread(read_alias))
            await asyncio.wait_for(attempted.wait(), 5)
            await asyncio.wait_for(registry.aencrypt(b"independent", backend="other"), 5)
        finally:
            release.set()
        await asyncio.wait_for(finished.wait(), 5)
        self.assertEqual(await asyncio.wait_for(alias, 5), b"previous")
        token = await registry.aencrypt(b"next")
        self.assertEqual(await registry.adecrypt(token, backend="alias"), b"next")


class MultiLoopRegistryTests(unittest.TestCase):
    def test_waiting_across_event_loops_uses_the_same_admission_queue(self):
        active, queued, release = threading.Event(), threading.Event(), threading.Event()
        issued: list[bytes] = []

        class HeldSyncBackend(SyncOnly):
            def encrypt(self, plaintext: bytes) -> bytes:
                issued.append(plaintext)
                if plaintext == b"first":
                    active.set()
                    if not release.wait(10):
                        raise AssertionError("First loop failed to release operation")
                return super().encrypt(plaintext)

        registry = BackendRegistry({"backend": HeldSyncBackend()}, default="backend")

        async def use_first_loop() -> bytes:
            return await asyncio.wait_for(registry.aencrypt(b"first"), 15)

        async def use_second_loop() -> bytes:
            task = asyncio.create_task(registry.aencrypt(b"second"))
            # The task reaches its first suspension before this task resumes.
            await asyncio.sleep(0)
            queued.set()
            return await asyncio.wait_for(task, 10)

        with ThreadPoolExecutor(max_workers=2) as threads:
            first = threads.submit(asyncio.run, use_first_loop())
            try:
                self.assertTrue(active.wait(5))
                second = threads.submit(lambda: asyncio.run(use_second_loop()))
                self.assertTrue(queued.wait(5))
                self.assertEqual(issued, [b"first"])
            finally:
                release.set()
            self.assertEqual(registry.decrypt(first.result(timeout=5)), b"first")
            self.assertEqual(registry.decrypt(second.result(timeout=5)), b"second")
        self.assertEqual(issued, [b"first", b"second"])


class SyncAdapterForkTests(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "fork"), "requires fork")
    def test_child_does_not_inherit_adapter_lock_held_by_a_parent_worker(self):
        import signal

        entered, release = threading.Event(), threading.Event()

        class HeldSyncBackend(SyncOnly):
            def encrypt(self, plaintext: bytes) -> bytes:
                if plaintext == b"parent":
                    entered.set()
                    if not release.wait(10):
                        raise AssertionError("Parent operation was not released")
                return super().encrypt(plaintext)

        registry = BackendRegistry({"backend": HeldSyncBackend()}, default="backend")
        with ThreadPoolExecutor(1) as pool:
            parent = pool.submit(registry.encrypt, b"parent")
            try:
                self.assertTrue(entered.wait(5))
                child = os.fork()
                if child == 0:
                    signal.alarm(3)
                    ok = False
                    try:
                        ok = registry.decrypt(registry.encrypt(b"child")) == b"child"
                    finally:
                        os._exit(0 if ok else 1)
                _, status = os.waitpid(child, 0)
                self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            finally:
                release.set()
            self.assertEqual(registry.decrypt(parent.result(timeout=5)), b"parent")


if __name__ == "__main__":
    unittest.main()
