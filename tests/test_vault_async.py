"""Native async Transit through a deterministic HTTP transport; no service credentials."""

from __future__ import annotations

import asyncio
import json
import ssl
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from importlib.util import find_spec
from threading import Barrier, Event
from typing import TYPE_CHECKING
from unittest.mock import MagicMock, patch

from django_cryptic_fields import (
    BackendUnavailableError,
    InvalidCiphertextError,
    RetryableTransportError,
)
from django_cryptic_fields.vault import (
    VaultAppRole,
    VaultProfile,
    VaultTransitBackend,
    aclose_vault_clients,
    close_vault_clients,
)

if TYPE_CHECKING:
    import httpx

CIPHER = b"vault:v2:YWJj"
ROLE = VaultAppRole(role_id="role-fixture", secret_id="secret-fixture", mount="roles")
PROFILE = VaultProfile(
    address="https://vault.example.invalid:8200", namespace="org/name", approle=ROLE
)
LOGIN = "/v1/auth/roles/login"
LIMIT = 5


@unittest.skipUnless(find_spec("httpx"), "requires the vault extra")
class AsyncVaultTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import httpx

        self.backend = VaultTransitBackend(PROFILE, key="key")
        self.clients = []
        self.options = []
        self.requests = []
        self.logins = 0
        self.gate = asyncio.Event()
        self.gate.set()
        self.started = asyncio.Event()
        self.now = 1000.0
        self.failure = None
        self.login_status = 200
        self.transit_status = 200
        original = httpx.AsyncClient

        def factory(**kwargs):
            self.options.append(kwargs)
            obj = original(transport=httpx.MockTransport(self.handle), **kwargs)
            self.clients.append(obj)
            return obj

        self.enterCM(patch("httpx.AsyncClient", side_effect=factory))
        self.enterCM(patch("django_cryptic_fields.vault.monotonic", new=lambda: self.now))
        self.addCleanup(close_vault_clients)
        self.addAsyncCleanup(aclose_vault_clients)

    def enterCM(self, cm):
        # unittest.TestCase.enterContext is unavailable on the supported Python 3.10.
        value = cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)
        return value

    async def handle(self, request: httpx.Request) -> httpx.Response:
        import httpx

        self.requests.append(request)
        if request.url.path == LOGIN:
            self.logins += 1
            self.started.set()
            await self.gate.wait()
            if self.login_status != 200:
                return httpx.Response(self.login_status, json={"errors": ["remote-secret-fixture"]})
            return httpx.Response(
                200, json={"auth": {"client_token": f"token-{self.logins}", "lease_duration": 120}}
            )
        if self.failure:
            raise self.failure
        if self.transit_status != 200:
            return httpx.Response(
                self.transit_status,
                headers={"Location": "https://redirect.invalid/"},
                json={"errors": ["remote-secret-fixture"]},
            )
        if "/encrypt/" in request.url.path:
            return httpx.Response(200, json={"data": {"ciphertext": CIPHER.decode()}})
        return httpx.Response(200, json={"data": {"plaintext": "YWJj"}})

    async def test_native_wire_reuse_across_keys_static_or_approle_and_namespace_isolation(self):
        self.assertFalse(self.clients)
        self.assertEqual(await self.backend.aencrypt(b"abc"), CIPHER)
        equal_backend = VaultTransitBackend(
            replace(PROFILE, approle=replace(ROLE)), key="other", mount="kv-transit"
        )
        self.assertEqual(await equal_backend.adecrypt(CIPHER), b"abc")
        self.assertEqual(
            [r.url.path for r in self.requests],
            [LOGIN, "/v1/transit/encrypt/key", "/v1/kv-transit/decrypt/other"],
        )
        login, enc, dec = self.requests
        self.assertNotIn("X-Vault-Token", login.headers)
        self.assertEqual(
            json.loads(login.content), {"role_id": ROLE.role_id, "secret_id": ROLE.secret_id}
        )
        self.assertEqual(json.loads(enc.content), {"plaintext": "YWJj"})
        self.assertEqual(json.loads(dec.content), {"ciphertext": CIPHER.decode()})
        for request in self.requests:
            self.assertEqual(request.method, "POST")
            self.assertEqual(request.headers["X-Vault-Namespace"], "org/name")
        self.assertEqual(enc.headers["X-Vault-Token"], "token-1")
        self.assertEqual(dec.headers["X-Vault-Token"], "token-1")
        self.assertEqual(len(self.clients), 1)
        self.assertIs(self.options[0]["follow_redirects"], False)
        self.assertIs(self.options[0]["trust_env"], False)
        self.assertIs(self.options[0]["verify"], True)
        self.assertEqual(self.options[0]["timeout"], PROFILE.timeout)
        other = replace(PROFILE, namespace="another", token="static-fixture", approle=None)
        self.assertEqual(await VaultTransitBackend(other, key="key").aencrypt(b"abc"), CIPHER)
        self.assertEqual(self.requests[-1].headers["X-Vault-Token"], "static-fixture")
        self.assertEqual(self.requests[-1].headers["X-Vault-Namespace"], "another")
        self.assertEqual(len(self.clients), 2)
        await aclose_vault_clients(other)
        self.assertTrue(self.clients[1].is_closed)
        self.assertFalse(self.clients[0].is_closed)

    async def test_delayed_first_login_heartbeat_refresh_and_cancelled_waiters(self):
        self.gate.clear()
        owner = asyncio.create_task(self.backend.aencrypt(b"abc"))
        await asyncio.wait_for(self.started.wait(), LIMIT)
        cancelled = asyncio.create_task(self.backend.aencrypt(b"cancel"))
        survivor = asyncio.create_task(self.backend.aencrypt(b"abc"))
        heartbeat = asyncio.Event()
        asyncio.get_running_loop().call_soon(heartbeat.set)
        await asyncio.wait_for(heartbeat.wait(), LIMIT)
        self.assertEqual(self.logins, 1)
        for task in (owner, cancelled):
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.gate.set()
        self.assertEqual(await asyncio.wait_for(survivor, LIMIT), CIPHER)
        self.assertEqual(len(self.requests), 2)
        self.now = 1089.0
        self.assertEqual(await self.backend.adecrypt(CIPHER), b"abc")
        self.now += 1
        self.started.clear()
        self.gate.clear()
        refresh = [asyncio.create_task(self.backend.adecrypt(CIPHER)) for _ in range(8)]
        await asyncio.wait_for(self.started.wait(), LIMIT)
        self.assertEqual(self.logins, 2)
        with self.assertRaisesRegex(RetryableTransportError, "busy"):
            await self.backend.aencrypt(b"overflow")
        self.gate.set()
        self.assertEqual(await asyncio.wait_for(asyncio.gather(*refresh), LIMIT), [b"abc"] * 8)
        self.assertTrue(all(r.headers["X-Vault-Token"] == "token-2" for r in self.requests[-8:]))

    async def test_shutdown_fences_in_progress_login_then_fresh_profile_recovers(self):
        self.gate.clear()
        pending = asyncio.create_task(self.backend.aencrypt(b"abc"))
        await asyncio.wait_for(self.started.wait(), LIMIT)
        # Sync-facing invalidation must never close this transport from the caller thread.
        await asyncio.to_thread(close_vault_clients, PROFILE)
        closing = asyncio.create_task(aclose_vault_clients(PROFILE))
        await asyncio.sleep(0)
        closing.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await closing
        self.gate.set()
        with self.assertRaises(RetryableTransportError):
            await asyncio.wait_for(pending, LIMIT)
        await aclose_vault_clients(PROFILE)
        self.assertEqual(len(self.requests), 1)
        self.assertTrue(self.clients[0].is_closed)
        self.assertEqual(await self.backend.aencrypt(b"abc"), CIPHER)
        self.assertEqual(self.logins, 2)

    async def test_outage_and_failed_login_have_bounded_backoff_without_stale_call(self):
        self.login_status = 503
        for _ in range(3):
            with self.assertRaises(RetryableTransportError) as caught:
                await self.backend.aencrypt(b"private-input")
            self.assertIsNone(caught.exception.__context__)
            self.assertNotIn("remote-secret", str(caught.exception))
        self.assertEqual(self.logins, 1)
        self.assertEqual(len(self.requests), 1)
        self.now += 1
        self.login_status = 200
        self.assertEqual(await self.backend.aencrypt(b"abc"), CIPHER)

    async def test_rejects_bad_local_input_redirects_and_tls_without_leaking_remote_body(self):
        import httpx

        with self.assertRaises(InvalidCiphertextError):
            await self.backend.adecrypt(b"not-a-token")
        self.assertFalse(self.clients)
        self.transit_status = 307
        with self.assertRaises(BackendUnavailableError) as denied:
            await self.backend.aencrypt(b"abc")
        self.assertIs(type(denied.exception), BackendUnavailableError)
        self.assertEqual(len(self.requests), 2)
        self.assertNotIn("remote-secret", str(denied.exception))
        self.transit_status = 200
        bad_ca = httpx.ConnectError("fixture-private-value")
        bad_ca.__cause__ = ssl.SSLCertVerificationError("fixture-private-value")
        for exc, category in (
            (bad_ca, BackendUnavailableError),
            (httpx.ConnectError("fixture-private-value"), RetryableTransportError),
            (httpx.ReadTimeout("fixture-private-value"), RetryableTransportError),
            (httpx.ReadError("reset by peer"), RetryableTransportError),
            (httpx.WriteError("broken pipe"), RetryableTransportError),
            (
                httpx.RemoteProtocolError("Server disconnected without sending a response."),
                RetryableTransportError,
            ),
            (
                httpx.RemoteProtocolError("malformed fixture-private-value header"),
                BackendUnavailableError,
            ),
        ):
            with self.subTest(category=category):
                self.failure = exc
                with self.assertRaises(category) as caught:
                    await self.backend.aencrypt(b"abc")
                self.assertIs(type(caught.exception), category)
                self.assertIsNone(caught.exception.__context__)
                self.assertNotIn("fixture-private", str(caught.exception))

    async def test_loop_affine_client_but_shared_profile_and_lease(self):
        self.assertEqual(await self.backend.aencrypt(b"abc"), CIPHER)
        outer = self.clients[0]

        async def other_loop():
            try:
                self.assertEqual(await self.backend.adecrypt(CIPHER), b"abc")
            finally:
                await aclose_vault_clients()

        await asyncio.to_thread(asyncio.run, other_loop())
        self.assertEqual(self.logins, 1)
        self.assertEqual(len(self.clients), 2)
        self.assertTrue(self.clients[1].is_closed)
        self.assertFalse(outer.is_closed)
        self.assertEqual(await self.backend.adecrypt(CIPHER), b"abc")
        self.assertEqual(self.logins, 1)

    @unittest.skipUnless(find_spec("hvac"), "requires sync Vault client")
    async def test_sync_and_async_share_one_pending_login_and_can_read_each_others_format(self):
        from requests import Response

        waiting = Event()

        def send(_session, request, **_kwargs):
            self.assertNotIn("/login", request.url)
            self.assertEqual(request.headers["X-Vault-Token"], "token-1")
            data = (
                {"plaintext": "YWJj"}
                if "/decrypt/" in request.url
                else {"ciphertext": CIPHER.decode()}
            )
            response = Response()
            response.status_code = 200
            response._content = json.dumps({"data": data}).encode()
            response._content_consumed = True
            return response

        from django_cryptic_fields import vault

        original = vault._claim_auth

        def observed_claim(pool, generation, now):
            result = original(pool, generation, now)
            if result is not None and not isinstance(result, str):
                waiting.set()
            return result

        self.gate.clear()
        pending = asyncio.create_task(self.backend.aencrypt(b"abc"))
        await asyncio.wait_for(self.started.wait(), LIMIT)
        with (
            patch("requests.sessions.Session.send", autospec=True, side_effect=send),
            patch.object(vault, "_claim_auth", side_effect=observed_claim),
        ):
            sync = asyncio.create_task(asyncio.to_thread(self.backend.decrypt, CIPHER))
            self.assertTrue(await asyncio.to_thread(waiting.wait, LIMIT))
            self.gate.set()
            self.assertEqual(await pending, CIPHER)
            self.assertEqual(await sync, b"abc")
            sync_cipher = await asyncio.to_thread(self.backend.encrypt, b"abc")
            self.assertEqual(await self.backend.adecrypt(sync_cipher), b"abc")
        self.assertEqual(self.logins, 1)

    async def test_eight_busy_sync_sessions_are_not_evicted_but_one_idle_session_can_handoff(self):
        from django_cryptic_fields import vault

        profile = replace(PROFILE, token="test-token", approle=None)
        backend = VaultTransitBackend(profile, key="key")
        occupied = Barrier(9, timeout=LIMIT)
        release, close_started, close_allowed = Event(), Event(), Event()
        sync_sessions = []

        def hold(*_args):
            occupied.wait()
            assert release.wait(LIMIT)
            return CIPHER.decode()

        def retire():
            close_started.set()
            assert close_allowed.wait(LIMIT)

        def open_session(_profile):
            session = MagicMock()
            session.call.side_effect = hold
            session.close.side_effect = retire
            sync_sessions.append(session)
            return session

        with (
            patch.object(vault, "_new_client", side_effect=open_session),
            ThreadPoolExecutor(8) as workers,
        ):
            calls = [asyncio.wrap_future(workers.submit(backend.encrypt, b"abc")) for _ in range(8)]
            try:
                await asyncio.to_thread(occupied.wait)
                with self.assertRaisesRegex(RetryableTransportError, "busy"):
                    await backend.aencrypt(b"abc")
                self.assertFalse(close_started.is_set())
            finally:
                release.set()
            self.assertEqual(await asyncio.gather(*calls), [CIPHER] * 8)
            pending = asyncio.create_task(backend.aencrypt(b"abc"))
            try:
                self.assertTrue(await asyncio.to_thread(close_started.wait, LIMIT))
                # The retiring idle session still consumes its slot. Not even a new
                # underlying HTTPX client can be created before close completes.
                self.assertFalse(self.clients)
                self.assertEqual(vault._clients.pools[profile].total, 8)
            finally:
                close_allowed.set()
            self.assertEqual(await asyncio.wait_for(pending, LIMIT), CIPHER)
            self.assertEqual(sum(session.close.call_count for session in sync_sessions), 1)
            self.assertEqual(len(self.clients), 1)
            self.assertEqual(vault._clients.pools[profile].total, 8)

    async def test_sync_reclaims_only_idle_owner_loop_client_not_a_request_in_flight(self):
        from django_cryptic_fields import _vault_async, vault

        retired = asyncio.Event()
        original = _vault_async.LoopClient._close
        owner = asyncio.get_running_loop()

        async def close_on_owner(client):
            self.assertIs(asyncio.get_running_loop(), owner)
            await original(client)
            retired.set()

        fake = MagicMock()
        fake.call.return_value = CIPHER.decode()
        fake.login.return_value = ("sync-token", 120)
        with (
            patch.object(vault, "_MAX_CLIENTS", 1),
            patch.object(vault, "_new_client", return_value=fake),
            patch.object(_vault_async.LoopClient, "_close", close_on_owner),
        ):
            self.gate.clear()
            pending = asyncio.create_task(self.backend.aencrypt(b"abc"))
            await asyncio.wait_for(self.started.wait(), LIMIT)
            with self.assertRaisesRegex(RetryableTransportError, "busy"):
                await asyncio.to_thread(self.backend.encrypt, b"abc")
            self.assertFalse(retired.is_set())
            self.gate.set()
            self.assertEqual(await pending, CIPHER)
            # Original sync operation fails fast, rather than blocking its own event loop.
            with self.assertRaisesRegex(RetryableTransportError, "busy"):
                await asyncio.to_thread(self.backend.encrypt, b"abc")
            await asyncio.wait_for(retired.wait(), LIMIT)
            self.assertTrue(self.clients[0].is_closed)
            self.assertEqual(await asyncio.to_thread(self.backend.encrypt, b"abc"), CIPHER)

    async def test_irrevocably_closed_owner_does_not_exhaust_profile_slots(self):
        from django_cryptic_fields import vault

        profile = replace(PROFILE, token="static", approle=None)
        backend = VaultTransitBackend(profile, key="key")

        # Deliberately omit shutdown: the registry may release stale bookkeeping
        # but must never attempt I/O/close on a transport from a different loop.
        with patch.object(vault, "_MAX_CLIENTS", 1), patch.object(vault, "_MAX_PROFILES", 1):
            self.assertEqual(await asyncio.to_thread(asyncio.run, backend.aencrypt(b"abc")), CIPHER)
            stale = self.clients[0]
            self.assertFalse(stale.is_closed)
            next_backend = VaultTransitBackend(replace(profile, namespace="other"), key="key")
            self.assertEqual(await next_backend.aencrypt(b"abc"), CIPHER)
            self.assertEqual(len(self.clients), 2)
            self.assertFalse(stale.is_closed)

    async def test_old_coroutine_finalizers_cannot_complete_successor_login_or_free_live_slot(self):
        from django_cryptic_fields import _vault_async, vault

        state = vault._Clients()
        pool = state.pools[PROFILE] = vault._Pool(state)

        def abruptly_stop_owner():
            old = asyncio.new_event_loop()

            async def park():
                owner = object.__new__(_vault_async.LoopClient)
                owner.state, owner.pool, owner.profile, owner.loop = state, pool, PROFILE, old
                owner.generation = pool.generation
                owner.active = 2
                owner.closing = None
                owner.eviction_requested = owner.disposal_failed = False
                owner.drained = asyncio.Event()
                pool.async_clients[old] = owner
                pool.total = 3  # abandoned reservation of two, plus a still-owned sync slot

                async def never_returns(_role):
                    await old.create_future()
                    raise AssertionError("closed owner unexpectedly resumed")

                wire = MagicMock()
                wire.login = never_returns
                auth = owner._token(wire, ROLE)
                retire = owner._close()
                # Advance the actual production coroutine bodies to suspended await
                # points without creating intentionally destroyed pending Tasks.
                auth.send(None)
                retire.send(None)
                return owner, auth, retire

            try:
                return old.run_until_complete(park())
            finally:
                old.close()

        owner, old_auth, old_close = await asyncio.to_thread(abruptly_stop_owner)
        old_flight = pool.flight
        assert old_flight is not None
        with state.lock:
            self.assertIs(vault._get_pool(state, PROFILE), pool)
            self.assertTrue(old_flight.done())
            self.assertEqual(pool.total, 1)
            self.assertIsNone(vault._claim_auth(pool, pool.generation, vault.monotonic()))
            successor = pool.flight
            assert successor is not None
            self.assertIsNot(old_flight, successor)
        waiting = asyncio.wrap_future(successor)
        # Coroutine.close injects the same GeneratorExit as late GC finalization.
        # The old owner's finally paths must not publish, decrement, or detach.
        old_auth.close()
        old_close.close()
        owner.release()
        with state.lock:
            self.assertEqual(
                vault._complete_auth(
                    pool, pool.generation, old_flight, None, False, abandoned=True
                ),
                (None, True),
            )
            self.assertIs(pool.flight, successor)
            self.assertFalse(successor.done())
            self.assertEqual(pool.total, 1)
            self.assertIs(state.pools[PROFILE], pool)
            value, _ = vault._complete_auth(
                pool,
                pool.generation,
                successor,
                vault._lease(vault.monotonic(), "current", 120),
                False,
                abandoned=False,
            )
            self.assertEqual(value, "current")
        await asyncio.wait_for(waiting, LIMIT)
        with state.lock:
            self.assertEqual(vault._claim_auth(pool, pool.generation, vault.monotonic()), "current")

    async def _check_failed_transport_close(self, *, sync_reset: bool):
        from django_cryptic_fields import _vault_async, vault

        profile = replace(PROFILE, token="fixture", approle=None, timeout=LIMIT)
        backend = VaultTransitBackend(profile, key="key")
        state = vault._Clients()
        with patch.object(vault, "_clients", state), patch.object(vault, "_MAX_CLIENTS", 1):
            self.assertEqual(await backend.aencrypt(b"abc"), CIPHER)
            wire = self.clients[-1]
            started, release, finished = (asyncio.Event() for _ in range(3))

            async def fail_disposal():
                started.set()
                await release.wait()
                # Signal after this coroutine returns to the loop, not before
                # HTTPX/DCF process its failure in the current scheduling turn.
                asyncio.get_running_loop().call_soon(finished.set)
                raise OSError("private-close-details")

            with patch.object(wire, "aclose", side_effect=fail_disposal) as dispose:
                if sync_reset:
                    await asyncio.to_thread(close_vault_clients, profile)
                    await asyncio.wait_for(started.wait(), LIMIT)
                else:
                    bounded = _vault_async._bounded

                    async def short_observer(task, timeout, message):
                        self.assertEqual(timeout, profile.timeout)
                        return await bounded(task, 0.05, message)

                    with (
                        patch.object(_vault_async, "_bounded", short_observer),
                        self.assertRaisesRegex(RetryableTransportError, "still pending"),
                    ):
                        await aclose_vault_clients(profile)
                    self.assertTrue(started.is_set())

                release.set()
                await asyncio.wait_for(finished.wait(), LIMIT)
                for _ in range(2):
                    with self.assertRaises(BackendUnavailableError) as failed:
                        await aclose_vault_clients(profile)
                    self.assertIs(type(failed.exception), BackendUnavailableError)
                    self.assertIsNone(failed.exception.__context__)
                    self.assertNotIn("private-close-details", str(failed.exception))
                with self.assertRaises(BackendUnavailableError):
                    await backend.aencrypt(b"not-dispatched")
                with patch.object(vault, "_new_client") as sync_open:
                    with self.assertRaisesRegex(RetryableTransportError, "busy"):
                        await asyncio.to_thread(backend.encrypt, b"not-dispatched")
                    sync_open.assert_not_called()
                self.assertEqual(len(self.clients), 1)
                self.assertEqual(len(self.requests), 1)
                dispose.assert_awaited_once()
            # This particular transport is a test double; release the real
            # test client separately, without claiming public cleanup succeeded.
            await wire.aclose()

    async def test_failed_background_disposal_after_timeout_is_still_observable(self):
        await self._check_failed_transport_close(sync_reset=False)

    async def test_failed_disposal_after_sync_reset_is_still_observable(self):
        await self._check_failed_transport_close(sync_reset=True)

    async def test_executor_saturation_bounds_open_and_close_without_releasing_reserved_slot(self):
        from django_cryptic_fields import _vault_async, vault

        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
        occupied, released, retired = asyncio.Event(), Event(), asyncio.Event()
        profile = replace(PROFILE, token="fixture", approle=None, timeout=LIMIT)
        backend = VaultTransitBackend(profile, key="key")

        def occupy():
            loop.call_soon_threadsafe(occupied.set)
            assert released.wait(LIMIT)

        original = _vault_async.LoopClient._close

        async def watch_retirement(owner):
            await original(owner)
            retired.set()

        bounded = _vault_async._bounded

        async def bounded_at_barrier(task, timeout, message):
            self.assertEqual(timeout, profile.timeout)
            # Only known-blocked operations use a short observation window.
            # Normal open/recovery retains the same profile and its real budget.
            return await bounded(task, timeout if released.is_set() else 0.05, message)

        parked = loop.run_in_executor(None, occupy)
        try:
            await asyncio.wait_for(occupied.wait(), LIMIT)
            with (
                patch.object(_vault_async.LoopClient, "_close", watch_retirement),
                patch.object(_vault_async, "_bounded", bounded_at_barrier),
                patch.object(vault, "_MAX_CLIENTS", 1),
            ):
                with self.assertRaisesRegex(
                    RetryableTransportError, "waiting for the Vault transport"
                ):
                    await asyncio.wait_for(backend.aencrypt(b"abc"), LIMIT)
                pool = vault._clients.pools[profile]
                self.assertEqual(pool.total, 1)
                self.assertFalse(self.clients)
                self.assertFalse(self.requests)
                with self.assertRaisesRegex(RetryableTransportError, "cleanup is still pending"):
                    await asyncio.wait_for(aclose_vault_clients(profile), LIMIT)
                self.assertEqual(pool.total, 1)
                self.assertIs(vault._clients.pools[profile], pool)
                self.assertFalse(retired.is_set())
                released.set()
                await asyncio.wait_for(retired.wait(), LIMIT)
                self.assertTrue(self.clients[0].is_closed)
                self.assertFalse(self.requests)
                self.assertNotIn(profile, vault._clients.pools)
                await aclose_vault_clients(profile)  # truthful: finalized now
                self.assertEqual(await backend.aencrypt(b"abc"), CIPHER)
                self.assertEqual(len(self.clients), 2)
                self.assertEqual(len(self.requests), 1)
        finally:
            released.set()
            await parked
