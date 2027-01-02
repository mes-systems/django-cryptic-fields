"""Manage loop-owned HTTP connections with shared process-local profile authentication and lease state."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Callable
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, TypeVar

from . import vault
from .errors import BackendUnavailableError, ConfigurationError, RetryableTransportError

if TYPE_CHECKING:
    from ._vault_async_http import VaultAsyncHTTP
    from ._vault_batch import VaultBatch, _Plan
    from ._vault_http import VaultHTTP


T = TypeVar("T")


async def _bounded(task: asyncio.Future[T], timeout: float, message: str) -> T:
    # Bound this observer, not the underlying resource owner. In particular,
    # cancelling an asyncio wrapper cannot actually stop a queued/running thread.
    try:
        return await asyncio.wait_for(asyncio.shield(task), timeout)
    except asyncio.TimeoutError:
        pass
    raise RetryableTransportError(message)


@asynccontextmanager
async def _locked(state: vault._Clients) -> AsyncGenerator[None, None]:
    # The sync side holds this only around bounded metadata changes (never I/O).
    # In particular, never call a blocking acquire or Condition.wait on an ASGI loop.
    while not state.lock.acquire(blocking=False):
        await asyncio.sleep(0.001)
    try:
        yield
    finally:
        state.lock.release()


def _open(profile: vault.VaultProfile) -> VaultAsyncHTTP:
    try:
        from ._vault_async_http import VaultAsyncHTTP
    except ModuleNotFoundError as exc:
        if exc.name != "httpx":
            raise
        raise ConfigurationError("Install django-cryptic-fields[vault] to use Transit.") from None
    try:
        return VaultAsyncHTTP(profile)
    except (OSError, ValueError):
        pass
    raise BackendUnavailableError("Could not initialize the Vault HTTP transport.")


class _Donation:
    """Short-lived slot ticket; all transitions own the pool metadata lock."""

    def __init__(self, *, opening: bool) -> None:
        self.opening = opening
        self.started = False


class LoopClient:
    def __init__(
        self,
        state: vault._Clients,
        pool: vault._Pool,
        profile: vault.VaultProfile,
        displaced: VaultHTTP | None,
    ) -> None:
        self.state, self.pool, self.profile = state, pool, profile
        self.loop = asyncio.get_running_loop()
        self.generation = pool.generation
        self.active = 0
        self.eviction_requested = False
        self.disposal_failed = False
        self.drained = asyncio.Event()
        self.drained.set()
        self.retirements: set[_Donation] = set()
        self.opening: asyncio.Future[VaultAsyncHTTP]
        if displaced is None:
            self.opening = self.loop.create_task(asyncio.to_thread(_open, profile))
        else:
            self.opening = self.submit_retirement(
                displaced, self._open_after_retirement, opening=True
            )
        self.auth: asyncio.Task[str] | None = None
        self.closing: asyncio.Task[None] | None = None

    @property
    def slots(self) -> int:
        # Count admitted work OR physical transports, whichever costs more.
        # The opening donation owns the future loop transport's *same* slot.
        # Other donors add real sync transports until each close has finished,
        # even if a different caller cancels or completes in the meantime.
        return max(self.active, 1 + sum(not donor.opening for donor in self.retirements))

    def _retire_sync(self, displaced: VaultHTTP, donor: _Donation) -> None:
        with self.state.lock:
            if donor not in self.retirements:
                # The queued work was fenced before dispatch.
                raise BackendUnavailableError("Vault transport retirement was abandoned.")
            donor.started = True
        if not vault._dispose(
            self.state, self.profile, self.pool, displaced, recipient=self, donor=donor
        ):
            raise BackendUnavailableError("Could not close the Vault HTTP transport.")

    def _open_after_retirement(self, displaced: VaultHTTP, donor: _Donation) -> VaultAsyncHTTP:
        self._retire_sync(displaced, donor)
        if self.loop.is_closed():
            raise BackendUnavailableError("The Vault transport owner loop has closed.")
        return _open(self.profile)

    def abandon_queued_donors(self) -> None:
        # Metadata lock held. A dead loop cannot observe cancellation callbacks.
        # A queued donor may never run: fence and quarantine it instead of
        # forgetting an unretired sync resource. Started work is irrevocable
        # and remains charged until its worker records the real outcome.
        for donor in tuple(self.retirements):
            self._abandon_queued_donor(donor)

    def _abandon_queued_donor(self, donor: _Donation) -> None:
        if not donor.started:
            vault._record_disposal(
                self.state, self.profile, self.pool, closed=False, recipient=self, donor=donor
            )

    def _cancelled_donor(self, donor: _Donation) -> None:
        if self.loop.is_closed():
            return  # the stale-owner reap will disposition all queued tickets
        if not self.state.lock.acquire(blocking=False):
            self.loop.call_later(0.001, self._cancelled_donor, donor)
            return
        try:
            self._abandon_queued_donor(donor)
        finally:
            self.state.lock.release()

    def submit_retirement(
        self,
        displaced: VaultHTTP,
        operation: Callable[[VaultHTTP, _Donation], T],
        *,
        opening: bool = False,
    ) -> asyncio.Future[T]:
        # Under the registry lock. The ticket, not the asyncio Future, owns
        # the donor: cancelling queued executor work can prevent dispatch.
        donor = _Donation(opening=opening)
        self.retirements.add(donor)
        try:
            pending = self.loop.run_in_executor(None, operation, displaced, donor)
        except RuntimeError:
            self.retirements.remove(donor)
            self.pool.idle.append(displaced)
        else:
            pending.add_done_callback(
                lambda task: self._cancelled_donor(donor) if task.cancelled() else None
            )
            return pending
        raise BackendUnavailableError("Could not schedule Vault transport retirement.")

    def schedule_close(self, *, only_if_idle: bool = False) -> bool:
        # Called from any thread while holding the registry lock; close on the owner loop.
        try:
            self.loop.call_soon_threadsafe(self._check_idle if only_if_idle else self.start_close)
            return True
        except RuntimeError:
            # The owner shut down without aclose; never drive its transport on a new loop.
            return False

    def _check_idle(self) -> None:
        # Only the owning loop inspects Tasks. A cancelled request can still own
        # shared TLS initialization or login, and that is not idle capacity.
        if not self.state.lock.acquire(blocking=False):
            self.loop.call_later(0.001, self._check_idle)
            return
        try:
            if not self.active and self.opening.done() and (self.auth is None or self.auth.done()):
                self.start_close()
            else:
                self.eviction_requested = False
        finally:
            self.state.lock.release()

    def start_close(self) -> asyncio.Task[None]:
        if self.closing is None:
            self.closing = self.loop.create_task(self._close())
            # Sync close can initiate this without an awaiting caller; avoid logging
            # transport exceptions. Explicit aclose still observes terminal errors.
            self.closing.add_done_callback(
                lambda task: None if task.cancelled() else task.exception()
            )
        return self.closing

    async def _close(self) -> None:
        await self.drained.wait()
        if self.auth is not None:
            await asyncio.gather(self.auth, return_exceptions=True)
        await asyncio.gather(self.opening, return_exceptions=True)
        async with _locked(self.state):
            self.abandon_queued_donors()
        if not self.opening.cancelled() and self.opening.exception() is None:
            try:
                await self.opening.result().aclose()
            except Exception:  # noqa: BLE001 - never retain a transport failure or its traceback
                # A partially closed HTTP client cannot safely be reused or assumed
                # closed. Keep its slot charged. Retain only a boolean, never a
                # transport exception/traceback with request or credential data.
                async with _locked(self.state):
                    self.disposal_failed = True
                    self.eviction_requested = False
                return

        # A failed open never produced a transport; otherwise disposal succeeded.
        if not self.loop.is_closed():
            async with _locked(self.state):
                if self._owns_slot():
                    del self.pool.async_clients[self.loop]
                    self.pool.total -= self.slots - len(self.retirements)
                    if self.pool.total == 0:
                        del self.state.pools[self.profile]

    def _owns_slot(self) -> bool:
        # Caller holds the registry lock. A reused profile name is not ownership.
        return (
            self.state.pools.get(self.profile) is self.pool
            and self.pool.async_clients.get(self.loop) is self
        )

    def _checked(self) -> None:
        if self.disposal_failed:
            raise BackendUnavailableError("Could not close the Vault HTTP transport.")
        if (
            self.eviction_requested
            or self.closing is not None
            or self.generation != self.pool.generation
        ):
            raise RetryableTransportError("Vault profile was reset.")

    def _auth_finished(self, task: asyncio.Task[str]) -> None:
        # The last waiter may have been cancelled. Observe failure with no logging.
        if not task.cancelled():
            task.exception()
        if self.auth is task:
            self.auth = None

    async def _token(self, client: VaultAsyncHTTP, role: vault.VaultAppRole) -> str:
        deadline = self.loop.time() + 2 * self.profile.timeout
        while True:
            async with _locked(self.state):
                self._checked()
                now = vault.monotonic()
                decision = vault._claim_auth(self.pool, self.generation, now)
                if decision is None:
                    self.pool.async_leader = self
                    flight = self.pool.flight
                    assert flight is not None
            if isinstance(decision, str):
                return decision
            if decision is None:
                break
            # This concurrent Future carries only a wake-up and can belong to a sync
            # request or another loop. Never cancel it when THIS caller times out.
            try:
                await asyncio.wait_for(
                    asyncio.shield(asyncio.wrap_future(decision)), deadline - self.loop.time()
                )
            except asyncio.TimeoutError:
                break
        if decision is not None:
            raise RetryableTransportError("Timed out waiting for Vault AppRole login.")

        retryable = False
        lease = None
        abandoned = True
        try:
            vault.VaultProfile._require_current_policy(self.profile)
            lease = vault._lease(now, *(await client.login(role)))
            abandoned = False
        except RetryableTransportError:
            retryable = True
            abandoned = False
        except BackendUnavailableError:
            abandoned = False
        finally:
            value = None
            if not self.loop.is_closed():
                async with _locked(self.state):
                    value, retryable = vault._complete_auth(
                        self.pool,
                        self.generation,
                        flight,
                        lease,
                        retryable,
                        abandoned=abandoned or self.closing is not None,
                    )
        if value is not None:
            return value
        error = RetryableTransportError if retryable else BackendUnavailableError
        raise error("Vault AppRole login failed.")

    async def _transport(self) -> tuple[VaultAsyncHTTP, str]:
        try:
            transport = await _bounded(
                self.opening, self.profile.timeout, "Timed out waiting for the Vault transport."
            )
        except asyncio.CancelledError:
            if self.opening.cancelled():
                self.start_close()
            raise
        except Exception:
            self.start_close()
            raise
        if self.profile.approle is not None:
            if self.auth is None or self.auth.done():
                self.auth = self.loop.create_task(self._token(transport, self.profile.approle))
                self.auth.add_done_callback(self._auth_finished)
            # One cancelled caller does not cancel the shared AppRole request.
            token = await asyncio.shield(self.auth)
        else:
            assert self.profile.token is not None
            token = self.profile.token
        async with _locked(self.state):
            self._checked()
        vault.VaultProfile._require_current_policy(self.profile)
        return transport, token

    async def call(self, mount: str, key: str, value: str, encrypt: bool) -> str:
        transport, token = await self._transport()
        return await transport.call(mount, key, value, encrypt, token)

    async def batch(self, mount: str, key: str, body: VaultBatch) -> list[bytes]:
        transport, token = await self._transport()
        return await transport.batch(mount, key, body, token)

    def release(self) -> None:
        # No cancellation point in the finally path. Contended release is completed
        # on this loop and counted as active until release/drain actually succeeds.
        if self.loop.is_closed():
            return  # the registry reaps closed owners without touching their transports
        if not self.state.lock.acquire(blocking=False):
            self.loop.call_later(0.001, self.release)
            return
        try:
            if not self._owns_slot():
                return
            before = self.slots
            self.active -= 1
            self.pool.total += self.slots - before
            if self.active == 0:
                self.drained.set()
        finally:
            self.state.lock.release()


@asynccontextmanager
async def _borrow(profile: vault.VaultProfile) -> AsyncGenerator[LoopClient, None]:
    vault.VaultProfile._require_current_policy(profile)
    state = vault._clients
    loop = asyncio.get_running_loop()
    handoff: asyncio.Future[None] | None = None
    async with _locked(state):
        pool = vault._get_pool(state, profile)
        client = pool.async_clients.get(loop)
        if client is not None:
            client._checked()
        # Retain at most one idle keep-alive per loop. An exclusively borrowed
        # idle sync session may donate its slot, but no replacement may send
        # traffic until that session's close completes (including cancellation).
        before = client.slots if client is not None else 0
        displaced = None
        if client is None or client.active >= before:
            if pool.total >= vault._MAX_CLIENTS:
                if not pool.idle:
                    vault._pool_full(pool)
                displaced = pool.idle.pop()
            if client is None:
                client = pool.async_clients[loop] = LoopClient(state, pool, profile, displaced)
            elif displaced is not None:
                handoff = client.submit_retirement(displaced, client._retire_sync)
        client.active += 1
        pool.total += client.slots - before - int(displaced is not None)
        client.drained.clear()
    try:
        if handoff is not None:
            await _bounded(
                handoff, profile.timeout, "Timed out waiting for an idle Vault transport to retire."
            )
        yield client
    finally:
        if handoff is None or handoff.done():
            client.release()
        else:
            # Stay charged if the waiting coroutine is cancelled mid-close.
            def retired(task: asyncio.Future[None]) -> None:
                if not task.cancelled():
                    task.exception()
                client.release()

            handoff.add_done_callback(retired)


async def call(profile: vault.VaultProfile, mount: str, key: str, value: str, encrypt: bool) -> str:
    async with _borrow(profile) as client:
        return await client.call(mount, key, value, encrypt)


async def batch_call(
    profile: vault.VaultProfile, mount: str, key: str, body: VaultBatch
) -> list[bytes]:
    async with _borrow(profile) as client:
        return await client.batch(mount, key, body)


async def strict_batch_call(
    profile: vault.VaultProfile,
    mount: str,
    key: str,
    frozen: _Plan,
    versions: frozenset[int],
) -> list[bytes]:
    # Hold a single active borrow through metadata and every chunk. Never switch
    # a rotated AppRole token or return the owner to the pool between requests.
    vault.VaultProfile._require_strict(profile)
    async with _borrow(profile) as client:
        transport, token = await client._transport()
        approved = await transport.approved_key_version(mount, key, token, versions)
        if frozen.encrypt:
            try:
                frozen = await asyncio.wait_for(
                    asyncio.to_thread(vault._pin_plan, frozen, approved), profile.timeout
                )
            except asyncio.TimeoutError:
                raise RetryableTransportError("Timed out planning a Vault batch.") from None
        result: list[bytes] = []
        for batch in frozen:
            # Check reset/close after each await just as normal per-chunk calls do.
            async with _locked(client.state):
                client._checked()
            result.extend(await transport.batch(mount, key, batch, token))
        return result


async def close(profile: vault.VaultProfile | None) -> None:
    state = vault._clients
    loop = asyncio.get_running_loop()
    async with _locked(state):
        pools = [pool for name, pool in state.pools.items() if profile is None or profile == name]
        clients = [pool.async_clients[loop] for pool in pools if loop in pool.async_clients]
        tasks = [(client.start_close(), client.profile.timeout) for client in clients]
    if tasks:
        # Owner is retained until actual construction, draining and disposal finish.
        # A caller that times out must keep the loop alive and await cleanup again.
        await asyncio.gather(
            *(
                _bounded(task, timeout, "Vault cleanup is still pending on this event loop.")
                for task, timeout in tasks
            )
        )
    async with _locked(state):
        if any(client.disposal_failed for client in clients) or any(
            pool.failed_sync_closes for pool in pools
        ):
            raise BackendUnavailableError("Could not close the Vault HTTP transport.")
