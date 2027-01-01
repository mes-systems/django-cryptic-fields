"""Dedicated sync/async Vault wire tests. All credentials and payloads are synthetic."""

from __future__ import annotations

import asyncio
import json
import traceback
import unittest
from dataclasses import replace
from importlib.util import find_spec
from typing import TYPE_CHECKING
from unittest.mock import patch

from django_cryptic_fields import BackendRegistry
from django_cryptic_fields.errors import BatchFailureReason, BatchOperationError, ConfigurationError
from django_cryptic_fields.vault import (
    VaultAppRole,
    VaultProfile,
    VaultTransitBackend,
    aclose_vault_clients,
    close_vault_clients,
)

if TYPE_CHECKING:
    import httpx

PROFILE = VaultProfile(address="https://fixture.invalid", token="auth-marker-not-in-errors")
CIPHER = b"vault:v2:YWJj"
MARKER = "synthetic-remote-detail"
MAX_WAIT = 5


@unittest.skipUnless(find_spec("hvac") and find_spec("httpx"), "requires the vault extra")
class VaultBatchTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import httpx

        self.wire: list[tuple[str, bytes]] = []
        self.failure = None
        self.addCleanup(close_vault_clients)
        self.addAsyncCleanup(aclose_vault_clients)

        def sync(_session, prepared, **kwargs):
            from requests import Response

            self.assertFalse(kwargs["allow_redirects"])
            if prepared.url.endswith("/login"):
                self.assertNotIn("X-Vault-Token", prepared.headers)
                response = Response()
                status, body = self.answer(prepared.url, prepared.body)
                response.status_code = status
                response._content = json.dumps(body).encode()
                response._content_consumed = True
                return response
            self.assertTrue(kwargs["stream"])
            self.assertEqual(prepared.headers["Content-Type"], "application/json")
            self.assertEqual(prepared.headers["Accept-Encoding"], "identity")
            self.assertEqual(prepared.headers["X-Vault-Token"], PROFILE.token)
            self.assertEqual(int(prepared.headers["Content-Length"]), len(prepared.body))
            status, body = self.answer(prepared.url, prepared.body)
            response = Response()
            response.status_code = status
            response._content = json.dumps(body).encode()
            response._content_consumed = True
            return response

        async def route(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/login"):
                self.assertNotIn("X-Vault-Token", request.headers)
                status, body = self.answer(str(request.url), request.content)
                return httpx.Response(status, json=body)
            self.assertEqual(request.headers["Content-Type"], "application/json")
            self.assertEqual(request.headers["Accept-Encoding"], "identity")
            self.assertEqual(request.headers["X-Vault-Token"], PROFILE.token)
            self.assertEqual(int(request.headers["Content-Length"]), len(request.content))
            status, body = self.answer(str(request.url), request.content)
            return httpx.Response(status, json=body)

        self.client_factory = httpx.AsyncClient
        mocks = (
            patch("requests.sessions.Session.send", autospec=True, side_effect=sync),
            patch(
                "httpx.AsyncClient",
                side_effect=lambda **kw: self.client_factory(
                    transport=httpx.MockTransport(route), **kw
                ),
            ),
        )
        for mock in mocks:
            mock.start()
            self.addCleanup(mock.stop)

    def answer(self, url: str, raw: bytes) -> tuple[int, object]:
        self.wire.append((url, raw))
        sent = json.loads(raw)
        if url.endswith("/login"):
            self.assertEqual(set(sent), {"role_id", "secret_id"})
            return 403, {"errors": [MARKER]}
        self.assertEqual(set(sent), {"batch_input"})
        is_encrypt = "/encrypt/" in url
        value_field = "ciphertext" if is_encrypt else "plaintext"
        rows = [
            {"reference": row["reference"], value_field: CIPHER.decode() if is_encrypt else "YWJj"}
            for row in sent["batch_input"]
        ]
        if self.failure is not None and len(self.wire) == 2:
            return self.failure(rows, value_field)
        return 200, {"data": {"batch_results": rows}}

    async def run_batch(self, backend, native_async, encrypt, rows):
        if native_async:
            return await (backend.aencrypt_many(rows) if encrypt else backend.adecrypt_many(rows))
        return await asyncio.to_thread(
            backend.encrypt_many if encrypt else backend.decrypt_many, rows
        )

    async def test_real_wire_byte_cap_count_distinct_references_and_empty(self):
        backend = VaultTransitBackend(PROFILE, key="key", max_batch_items=1, max_batch_bytes=8192)
        for native_async in (False, True):
            with self.subTest(native_async=native_async):
                self.wire.clear()
                self.assertEqual(await self.run_batch(backend, native_async, True, []), [])
                self.assertEqual(self.wire, [])
                self.assertEqual(
                    await self.run_batch(backend, native_async, False, [CIPHER] * 2), [b"abc"] * 2
                )
                self.assertEqual(len(self.wire), 2)
                self.wire.clear()
                bytes_only = VaultTransitBackend(
                    PROFILE, key="key", max_batch_items=8, max_batch_bytes=8192
                )
                values = [b"a" * 3600, b"a" * 3600, b""]
                self.assertEqual(
                    await self.run_batch(bytes_only, native_async, True, values), [CIPHER] * 3
                )
                total = [body for _, body in self.wire]
                self.assertEqual(len(total), 2)
                self.assertTrue(all(len(body) <= 8192 for body in total))
                flattened = [item for raw in total for item in json.loads(raw)["batch_input"]]
                self.assertEqual(len({item["reference"] for item in flattened}), 3)
                self.assertEqual(flattened[2]["plaintext"], "")

    async def test_byte_subclasses_use_the_actual_buffer_for_admission_and_wire(self):
        from unittest.mock import Mock

        class Misleading(bytes):
            def __len__(self):
                return 1

            def __bytes__(self):
                raise AssertionError("must read the underlying byte buffer")

            def __radd__(self, other):
                raise AssertionError("must serialize an exact bytes object")

        for native_async in (False, True):
            with self.subTest(native_async=native_async):
                backend = VaultTransitBackend(PROFILE, key="key", max_batch_bytes=256)
                self.wire.clear()
                with self.assertRaises(BatchOperationError) as caught:
                    await self.run_batch(
                        backend, native_async, True, [b"ok", Misleading(b"x" * 1024)]
                    )
                self.assertEqual(caught.exception.indices, (1,))
                self.assertIs(caught.exception.reason, BatchFailureReason.OPERATION_FAILED)
                self.assertEqual(self.wire, [])

                oversized_ciphertext = Misleading(b"vault:v2:" + b"YWJj" * 100)
                with self.assertRaises(BatchOperationError) as caught:
                    await self.run_batch(backend, native_async, False, [oversized_ciphertext])
                self.assertEqual(caught.exception.indices, (0,))
                self.assertIs(caught.exception.reason, BatchFailureReason.OPERATION_FAILED)
                self.assertEqual(self.wire, [])

                # Mock can claim bytes as its __class__, but has no bytes buffer.
                with self.assertRaisesRegex(TypeError, "Every batch item must be bytes"):
                    await self.run_batch(backend, native_async, True, [Mock(spec=bytes)])
                self.assertEqual(self.wire, [])

                self.assertEqual(
                    await self.run_batch(backend, native_async, True, [Misleading(b"abc")]),
                    [CIPHER],
                )
                self.assertEqual(
                    await self.run_batch(backend, native_async, False, [Misleading(CIPHER)]),
                    [b"abc"],
                )
                self.assertEqual(len(self.wire), 2)
                rows = [json.loads(body)["batch_input"][0] for _, body in self.wire]
                self.assertEqual(rows[0]["plaintext"], "YWJj")
                self.assertEqual(rows[1]["ciphertext"], CIPHER.decode())
                self.assertTrue(all(len(body) <= 256 for _, body in self.wire))

    async def test_exact_boundary_and_late_oversize_preflight_without_io(self):
        for native_async in (False, True):
            with self.subTest(native_async=native_async):
                self.wire.clear()
                sample = b"eight"
                unbounded = VaultTransitBackend(PROFILE, key="key")
                await self.run_batch(unbounded, native_async, True, [sample])
                size = len(self.wire[0][1])
                self.wire.clear()
                exact = VaultTransitBackend(PROFILE, key="key", max_batch_bytes=size)
                self.assertEqual(
                    await self.run_batch(exact, native_async, True, [sample]), [CIPHER]
                )
                self.assertEqual(len(self.wire[0][1]), size)
                self.wire.clear()
                with self.assertRaises(BatchOperationError) as caught:
                    await self.run_batch(exact, native_async, True, [sample, b"late" * 1024])
                self.assertEqual(caught.exception.indices, (1,))
                self.assertEqual(self.wire, [])
                # Exact-size ciphertext similarly uses actual JSON framing.
                await self.run_batch(unbounded, native_async, False, [CIPHER])
                size = len(self.wire[0][1])
                self.wire.clear()
                below = VaultTransitBackend(PROFILE, key="key", max_batch_bytes=size - 1)
                with self.assertRaises(BatchOperationError):
                    await self.run_batch(below, native_async, False, [CIPHER])
                self.assertEqual(self.wire, [])

    async def test_partial_statuses_preserve_global_indices_and_never_resume(self):
        backend = VaultTransitBackend(PROFILE, key="key", max_batch_items=2)

        def mixed(rows, field):
            rows[1][field] = ""
            rows[1]["error"] = MARKER
            return 400, {"data": {"batch_results": rows}}

        def missing(rows, _field):
            return 200, {"data": {"batch_results": rows[1:]}}

        def reordered(rows, _field):
            return 200, {"data": {"batch_results": rows[::-1]}}

        def duplicate(rows, _field):
            return 200, {"data": {"batch_results": rows[:1] * 2}}

        def invalid_output(rows, field):
            rows[1][field] = "not valid encoded data"
            return 200, {"data": {"batch_results": rows}}

        def conflicting_row(rows, _field):
            rows[1]["error"] = MARKER
            return 200, {"data": {"batch_results": rows}}

        def misplaced_reference(rows, _field):
            rows[1]["reference"] = "not-from-this-batch"
            return 200, {"data": {"batch_results": rows}}

        def denied(rows, _field):
            return 403, {"errors": [MARKER], "data": {"batch_results": rows}}

        for native_async in (False, True):
            for fixture, want, reason in (
                (mixed, (3,), BatchFailureReason.OPERATION_FAILED),
                (missing, (2,), BatchFailureReason.INVALID_RESULT),
                (reordered, (2, 3), BatchFailureReason.INVALID_RESULT),
                (duplicate, (2, 3), BatchFailureReason.INVALID_RESULT),
                (invalid_output, (2, 3), BatchFailureReason.INVALID_RESULT),
                (conflicting_row, (2, 3), BatchFailureReason.INVALID_RESULT),
                (misplaced_reference, (2, 3), BatchFailureReason.INVALID_RESULT),
                (denied, (2, 3), BatchFailureReason.BACKEND_UNAVAILABLE),
            ):
                with self.subTest(native_async=native_async, fixture=fixture.__name__):
                    self.wire.clear()
                    self.failure = fixture
                    with self.assertRaises(BatchOperationError) as caught:
                        await self.run_batch(backend, native_async, False, [CIPHER] * 5)
                    self.assertEqual(caught.exception.indices, want)
                    self.assertIs(caught.exception.reason, reason)
                    text = "".join(traceback.format_exception(caught.exception)) + repr(
                        caught.exception
                    )
                    assert PROFILE.token is not None
                    for secret in (MARKER, CIPHER.decode(), PROFILE.token):
                        self.assertNotIn(secret, text)
                    self.assertEqual(len(self.wire), 2)

    async def test_denied_approle_before_dispatch_reports_no_attempted_items_via_public_registry(
        self,
    ):
        for native_async in (False, True):
            with self.subTest(native_async=native_async):
                self.wire.clear()
                profile = replace(
                    PROFILE,
                    token=None,
                    approle=VaultAppRole(role_id="role-fixture", secret_id="synthetic-secret-id"),
                )
                backend = VaultTransitBackend(profile, key="key", max_batch_items=2)
                registry = BackendRegistry({"vault": backend}, default="vault")
                values = [b"a", b"b", b"c"]
                try:
                    with self.assertRaises(BatchOperationError) as caught:
                        if native_async:
                            await registry.aencrypt_many(values)
                        else:
                            await asyncio.to_thread(registry.encrypt_many, values)
                    self.assertEqual(caught.exception.indices, ())
                    self.assertIs(caught.exception.reason, BatchFailureReason.BACKEND_UNAVAILABLE)
                    self.assertEqual(len(self.wire), 1)
                    self.assertTrue(self.wire[0][0].endswith("/auth/approle/login"))
                    self.assertNotIn(MARKER, str(caught.exception))
                    self.assertIsNone(caught.exception.__context__)
                finally:
                    await aclose_vault_clients(profile)
                    close_vault_clients(profile)

    async def test_top_level_errors_on_200_cannot_return_data_via_public_registry(self):
        backend = VaultTransitBackend(PROFILE, key="key", max_batch_items=2)
        registry = BackendRegistry({"vault": backend}, default="vault")
        for native_async in (False, True):
            for errors in ([MARKER], MARKER, None, [], [""]):
                with self.subTest(native_async=native_async, valid=errors == []):
                    self.wire.clear()

                    def response(rows, _field, *, errors=errors):
                        return 200, {
                            "errors": errors,
                            "warnings": ["fixture-warning"],
                            "data": {"batch_results": rows},
                        }

                    self.failure = response
                    values = [CIPHER] * 5

                    async def decrypt(native_async, values):
                        if native_async:
                            return await registry.adecrypt_many(values)
                        return await asyncio.to_thread(registry.decrypt_many, values)

                    if errors == []:
                        self.assertEqual(await decrypt(native_async, values), [b"abc"] * 5)
                        self.assertEqual(len(self.wire), 3)
                    else:
                        with self.assertRaises(BatchOperationError) as caught:
                            await decrypt(native_async, values)
                        self.assertIs(caught.exception.reason, BatchFailureReason.INVALID_RESULT)
                        self.assertEqual(caught.exception.indices, (2, 3))
                        self.assertNotIn(MARKER, str(caught.exception))
                        self.assertEqual(len(self.wire), 2)

    async def test_native_async_cancellation_does_not_dispatch_next_chunk(self):
        import httpx

        await aclose_vault_clients()
        started = asyncio.Event()
        cancelled = asyncio.Event()
        requests_seen = 0

        async def route(_request):
            nonlocal requests_seen
            requests_seen += 1
            started.set()
            try:
                await asyncio.Future()
            finally:
                cancelled.set()

        # Reuse the production HTTP request/pool path with a second explicit transport.
        def factory(**kwargs):
            return self.client_factory(transport=httpx.MockTransport(route), **kwargs)

        with patch("httpx.AsyncClient", side_effect=factory):
            backend = VaultTransitBackend(PROFILE, key="key", max_batch_items=1)
            task = asyncio.create_task(backend.aencrypt_many([b"first", b"second"]))
            try:
                await asyncio.wait_for(started.wait(), MAX_WAIT)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                await asyncio.wait_for(cancelled.wait(), MAX_WAIT)
                self.assertEqual(requests_seen, 1)
            finally:
                await aclose_vault_clients()

    def test_batch_options_are_strict_and_bounded(self):
        for option, value in (
            ("max_batch_items", True),
            ("max_batch_items", 1025),
            ("max_batch_bytes", 0),
            ("max_batch_bytes", 1048577),
        ):
            with self.subTest(option=option, value=value), self.assertRaises(ConfigurationError):
                if option == "max_batch_items":
                    VaultTransitBackend(PROFILE, key="key", max_batch_items=value)
                else:
                    VaultTransitBackend(PROFILE, key="key", max_batch_bytes=value)

    async def test_custom_sequence_preflight_keeps_loop_free_and_cancel_sends_nothing(self):
        import threading
        from collections import UserList

        backend = VaultTransitBackend(PROFILE, key="key")
        registry = BackendRegistry({"v": backend}, default="v")
        loop = asyncio.get_running_loop()
        owner = threading.get_ident()

        class Rows(UserList[bytes]):
            def __init__(self):
                super().__init__([CIPHER])
                self.entered, self.finished = asyncio.Event(), asyncio.Event()
                self.release = threading.Event()

            def __iter__(self):
                loop.call_soon_threadsafe(self.entered.set)
                try:
                    if threading.get_ident() == owner:
                        raise AssertionError("sequence evaluated on the event loop")
                    if not self.release.wait(MAX_WAIT):
                        raise AssertionError("test preflight was not released")
                    return iter(self.data)
                finally:
                    loop.call_soon_threadsafe(self.finished.set)

        for op in (
            backend.aencrypt_many,
            backend.adecrypt_many,
            registry.aencrypt_many,
            registry.adecrypt_many,
        ):
            with self.subTest(operation=op.__qualname__):
                rows = Rows()
                task = asyncio.create_task(op(rows))
                try:
                    await asyncio.wait_for(rows.entered.wait(), MAX_WAIT)
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await asyncio.wait_for(task, MAX_WAIT)
                finally:
                    rows.release.set()
                    await asyncio.wait_for(rows.finished.wait(), MAX_WAIT)
                self.assertEqual(self.wire, [])

    async def test_native_planning_deadline_dispatches_nothing_reports_no_guessed_indices(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event

        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
        started = asyncio.Event()
        release = Event()

        def occupied():
            loop.call_soon_threadsafe(started.set)
            assert release.wait(MAX_WAIT)

        task = loop.run_in_executor(None, occupied)
        try:
            await asyncio.wait_for(started.wait(), MAX_WAIT)
            backend = VaultTransitBackend(replace(PROFILE, timeout=0.05), key="key")
            with self.assertRaises(BatchOperationError) as caught:
                await asyncio.wait_for(backend.aencrypt_many([b"item"]), MAX_WAIT)
            self.assertEqual(caught.exception.indices, ())
            self.assertIs(caught.exception.reason, BatchFailureReason.RETRYABLE_TRANSPORT)
            self.assertEqual(self.wire, [])
        finally:
            release.set()
            await task
