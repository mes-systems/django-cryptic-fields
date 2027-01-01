"""Public scalar Transit calls keep preparation and result admission off the ASGI loop."""

from __future__ import annotations

import asyncio
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from importlib.util import find_spec
from threading import Event, get_ident
from unittest.mock import patch

from django_cryptic_fields import (
    ConfigurationError,
    InvalidCiphertextError,
    RetryableTransportError,
    vault,
)
from django_cryptic_fields.vault import (
    VaultProfile,
    VaultTransitBackend,
    aclose_vault_clients,
    close_vault_clients,
)

SMALL_PLAINTEXT = b"\xfb\xff\0"
SMALL_NATIVE = b"vault:v2:+/8A"
PLAINTEXT = SMALL_PLAINTEXT * 48 * 1024
ENCODED = "+/8A" * 48 * 1024
NATIVE = b"vault:v2:" + ENCODED.encode("ascii")
WAIT = 5


class ActualBytes(bytes):
    """The actual bytes buffer, not application callbacks, supplies the wire value."""

    def __bytes__(self):
        raise AssertionError("Unexpected subclass callback.")

    def decode(self, *args, **kwargs):
        raise AssertionError("Unexpected subclass callback.")

    def __len__(self):
        raise AssertionError("Unexpected subclass callback.")


class NotBytes:
    @property
    def __class__(self):
        return bytes


@unittest.skipUnless(find_spec("httpx"), "requires the vault extra")
class VaultScalarAsyncTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import httpx

        self.profile = VaultProfile(address="https://vault.example.invalid", token="fixture")
        self.backend = VaultTransitBackend(self.profile, key="key")
        self.requests = []
        self.owner = get_ident()

        async def route(request):
            self.assertEqual(get_ident(), self.owner)
            self.requests.append((request.url.path, json.loads(request.content)))
            return httpx.Response(
                200,
                json={"data": {"ciphertext": NATIVE.decode(), "plaintext": ENCODED}},
            )

        original = httpx.AsyncClient
        client_patch = patch(
            "httpx.AsyncClient",
            side_effect=lambda **kwargs: original(transport=httpx.MockTransport(route), **kwargs),
        )
        client_patch.start()
        self.addCleanup(client_patch.stop)
        self.addCleanup(close_vault_clients)
        self.addAsyncCleanup(aclose_vault_clients)

    async def exercise_blocked_codec(self, owner, name, operation, value, result, *, after, action):
        # Deliberately pause one real codec in its worker. No elapsed-time threshold
        # is used to distinguish responsiveness; the main task can release it only
        # if the loop is free. The inline baseline fails immediately, not by hanging.
        actual = getattr(owner, name)
        loop = asyncio.get_running_loop()
        entered = asyncio.Event()
        release = Event()
        exited = Event()
        previous = len(self.requests)

        def blocked(*args):
            try:
                if get_ident() == self.owner:
                    entered.set()
                    raise AssertionError("Scalar codec ran on the owning event loop.")
                loop.call_soon_threadsafe(entered.set)
                if not release.wait(WAIT):
                    raise AssertionError("Worker was not released.")
                return actual(*args)
            finally:
                exited.set()

        with patch.object(owner, name, new=blocked):
            task = asyncio.create_task(operation(value))
            try:
                await asyncio.wait_for(entered.wait(), WAIT)
                if task.done():
                    await task  # report the inline-codec failure directly
                self.assertEqual(len(self.requests) - previous, int(after))
                self.assertFalse(task.done())
                if action == "cancel":
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                elif action == "timeout":
                    with self.assertRaisesRegex(
                        RetryableTransportError, "processing a Vault value"
                    ):
                        await asyncio.wait_for(task, WAIT)
                elif action == "revoke":
                    # The policy can change while preparation is in a worker. A
                    # profile from ordinary mode must not then dispatch in strict mode.
                    with patch.object(
                        vault, "resolve_pqc_policy", return_value=(True, frozenset())
                    ):
                        release.set()
                        with self.assertRaises(ConfigurationError):
                            await asyncio.wait_for(task, WAIT)
                else:
                    release.set()
                    self.assertEqual(await asyncio.wait_for(task, WAIT), result)
            finally:
                release.set()
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                self.assertTrue(await asyncio.to_thread(exited.wait, WAIT))
        self.assertEqual(
            len(self.requests) - previous,
            int(after or action == "complete"),
        )

    async def test_real_wire_calls_leave_loop_free_during_input_and_output_codecs(self):
        for owner, name, op, value, result, after in (
            (vault, "_encrypt_input", self.backend.aencrypt, PLAINTEXT, NATIVE, False),
            (vault, "_encrypt_output", self.backend.aencrypt, PLAINTEXT, NATIVE, True),
            (
                VaultTransitBackend,
                "_preflight_envelope_ciphertext",
                self.backend.adecrypt,
                NATIVE,
                PLAINTEXT,
                False,
            ),
            (vault, "_decrypt_output", self.backend.adecrypt, NATIVE, PLAINTEXT, True),
        ):
            with self.subTest(codec=name):
                await self.exercise_blocked_codec(
                    owner, name, op, value, result, after=after, action="complete"
                )
        self.assertEqual(
            self.requests,
            [
                ("/v1/transit/encrypt/key", {"plaintext": ENCODED}),
                ("/v1/transit/encrypt/key", {"plaintext": ENCODED}),
                ("/v1/transit/decrypt/key", {"ciphertext": NATIVE.decode()}),
                ("/v1/transit/decrypt/key", {"ciphertext": NATIVE.decode()}),
            ],
        )

    async def test_cancelled_preparation_does_not_dispatch(self):
        await self.exercise_blocked_codec(
            vault,
            "_encrypt_input",
            self.backend.aencrypt,
            PLAINTEXT,
            NATIVE,
            after=False,
            action="cancel",
        )
        # The next operation is independent and can use the same profile.
        self.assertEqual(await self.backend.aencrypt(PLAINTEXT), NATIVE)
        self.assertEqual(len(self.requests), 1)

    async def test_policy_change_during_preparation_prevents_dispatch(self):
        await self.exercise_blocked_codec(
            vault,
            "_encrypt_input",
            self.backend.aencrypt,
            PLAINTEXT,
            NATIVE,
            after=False,
            action="revoke",
        )

    async def test_saturated_executor_during_large_preparation_never_borrows_a_client(self):
        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
        occupied = asyncio.Event()
        release = Event()

        def park():
            loop.call_soon_threadsafe(occupied.set)
            if not release.wait(WAIT):
                raise AssertionError("Worker was not released.")

        parked = loop.run_in_executor(None, park)
        profile = replace(self.profile, timeout=0.1)
        backend = VaultTransitBackend(profile, key="key")
        try:
            await asyncio.wait_for(occupied.wait(), WAIT)
            with self.assertRaisesRegex(RetryableTransportError, "processing a Vault value"):
                await asyncio.wait_for(backend.aencrypt(PLAINTEXT), WAIT)
            self.assertNotIn(profile, vault._clients.pools)
            self.assertFalse(self.requests)
        finally:
            release.set()
            await parked

    async def test_output_timeout_after_dispatch_does_not_repeat_the_request(self):
        backend = VaultTransitBackend(replace(self.profile, timeout=1), key="key")
        await self.exercise_blocked_codec(
            vault,
            "_encrypt_output",
            backend.aencrypt,
            PLAINTEXT,
            NATIVE,
            after=True,
            action="timeout",
        )

    async def test_genuine_bytes_subclasses_no_callbacks_or_spoofed_inputs(self):
        self.assertEqual(await self.backend.aencrypt(ActualBytes(PLAINTEXT)), NATIVE)
        self.assertEqual(await self.backend.adecrypt(ActualBytes(NATIVE)), PLAINTEXT)
        for op in (self.backend.aencrypt, self.backend.adecrypt):
            with self.assertRaises(TypeError):
                await op(NotBytes())  # ty: ignore[invalid-argument-type]
        with self.assertRaises(InvalidCiphertextError):
            await self.backend.adecrypt(b"not-a-token")
        self.assertEqual(
            self.requests,
            [
                ("/v1/transit/encrypt/key", {"plaintext": ENCODED}),
                ("/v1/transit/decrypt/key", {"ciphertext": NATIVE.decode()}),
            ],
        )


class VaultScalarSyncTests(unittest.TestCase):
    def test_subclasses_and_spoofed_values_use_same_byte_boundary(self):
        backend = VaultTransitBackend(
            VaultProfile(address="https://vault.example.invalid", token="fixture"), key="key"
        )
        self.addCleanup(close_vault_clients)
        # Native I/O adapter substituted only at the borrow boundary; check the
        # actual serialized values and prove malformed inputs never open a client.
        with patch.object(vault, "_new_client") as make:
            for op in (backend.encrypt, backend.decrypt):
                with self.assertRaises(TypeError):
                    op(NotBytes())  # ty: ignore[invalid-argument-type]
            with self.assertRaises(InvalidCiphertextError):
                backend.decrypt(b"bad")
            make.assert_not_called()
            make.return_value.call.side_effect = [SMALL_NATIVE.decode(), "+/8A"]
            self.assertEqual(backend.encrypt(ActualBytes(SMALL_PLAINTEXT)), SMALL_NATIVE)
            self.assertEqual(backend.decrypt(ActualBytes(SMALL_NATIVE)), SMALL_PLAINTEXT)
            self.assertEqual(
                [call.args for call in make.return_value.call.call_args_list],
                [
                    ("transit", "key", "+/8A", True),
                    ("transit", "key", SMALL_NATIVE.decode(), False),
                ],
            )
            close_vault_clients()
