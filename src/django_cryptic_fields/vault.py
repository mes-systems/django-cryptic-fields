"""Optional Vault Transit backend. Importing or configuring it does not open a client."""

from __future__ import annotations

import base64
import os
import re
from binascii import Error as Base64Error
from collections.abc import Generator, Sequence
from concurrent.futures import Future
from contextlib import contextmanager
from dataclasses import dataclass, field
from threading import Condition, Lock
from time import monotonic
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .errors import (
    BackendUnavailableError,
    BatchFailureReason,
    BatchOperationError,
    ConfigurationError,
    InvalidCiphertextError,
    RetryableTransportError,
)

if TYPE_CHECKING:
    from asyncio import AbstractEventLoop

    from ._vault_async import LoopClient
    from ._vault_http import VaultHTTP

_SEGMENT = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*")
_ORIGIN = re.compile(r"https://(?:[A-Za-z0-9.-]+|\[[A-Fa-f0-9:]+\])(?::[0-9]+)?")
_CIPHERTEXT = re.compile(rb"vault:v[1-9][0-9]*:([A-Za-z0-9+/]+={0,2})")
_CREDENTIAL = re.compile(r"[!-~]+")


def _credential(value: object) -> bool:
    return isinstance(value, str) and _CREDENTIAL.fullmatch(value) is not None


def _decode_canonical(encoded: str | bytes) -> bytes | None:
    try:
        raw = encoded.encode("ascii") if isinstance(encoded, str) else encoded
        decoded = base64.b64decode(raw, validate=True)
    except (ValueError, Base64Error):
        return None
    return decoded if base64.b64encode(decoded) == raw else None


def _is_native_token(token: bytes) -> bool:
    # Validate the documented wire encoding only. Vault still authenticates it.
    match = _CIPHERTEXT.fullmatch(token)
    return match is not None and _decode_canonical(match[1]) is not None


@dataclass(frozen=True, slots=True, kw_only=True)
class VaultAppRole:
    """Explicit AppRole credentials; the SecretID must support repeated login."""

    role_id: str = field(repr=False)
    secret_id: str = field(repr=False)
    mount: str = "approle"

    def __post_init__(self) -> None:
        if not _credential(self.role_id) or not _credential(self.secret_id):
            raise ConfigurationError("Vault AppRole requires a RoleID and SecretID.")
        if not isinstance(self.mount, str) or not _SEGMENT.fullmatch(self.mount):
            raise ConfigurationError("Invalid Vault AppRole mount.")


@dataclass(frozen=True, slots=True, kw_only=True)
class VaultProfile:
    """Trusted connection and authentication profile for one process-local pool."""

    address: str
    token: str | None = field(default=None, repr=False)
    approle: VaultAppRole | None = field(default=None, repr=False)
    namespace: str | None = None
    ca_bundle: str | None = None
    timeout: float = 5.0

    def __post_init__(self) -> None:
        if not isinstance(self.address, str) or not _ORIGIN.fullmatch(self.address):
            raise ConfigurationError("Vault address must be an HTTPS origin without a path.")
        try:
            port = urlsplit(self.address).port
        except ValueError:
            port = 0
        if port == 0:
            raise ConfigurationError("Invalid Vault address.")
        if self.approle is None:
            if not _credential(self.token):
                raise ConfigurationError("A nonempty static Vault token is required.")
        elif not isinstance(self.approle, VaultAppRole) or self.token is not None:
            raise ConfigurationError("Configure exactly one Vault authentication method.")
        if self.namespace is not None and (
            not isinstance(self.namespace, str)
            or not all(_SEGMENT.fullmatch(p) for p in self.namespace.split("/"))
        ):
            raise ConfigurationError("Invalid Vault namespace.")
        if self.ca_bundle is not None and (
            not isinstance(self.ca_bundle, str) or not os.path.isabs(self.ca_bundle)
        ):
            raise ConfigurationError("Vault CA bundle must be an absolute path.")
        if (
            isinstance(self.timeout, bool)
            or not isinstance(self.timeout, (float, int))
            or not 0 < self.timeout <= 300
        ):
            raise ConfigurationError(
                "Vault timeout must be a positive number of at most 300 seconds."
            )


_MAX_CLIENTS = 8
_MAX_PROFILES = 32


@dataclass(frozen=True, slots=True)
class _TokenLease:
    value: str = field(repr=False)
    refresh_at: float


class _Pool:
    def __init__(self, state: _Clients) -> None:
        self.idle: list[VaultHTTP] = []
        self.total = 0  # idle, borrowed, being constructed, or closing
        self.generation = 0
        self.changed = Condition(state.lock)
        self.flight: Future[None] | None = None
        self.async_leader: LoopClient | None = None
        self.async_clients: dict[AbstractEventLoop, LoopClient] = {}
        self.token: _TokenLease | None = None
        self.failures = 0
        self.retry_at = 0.0
        self.retryable = False


class _Clients:
    def __init__(self) -> None:
        self.lock = Lock()
        self.pools: dict[VaultProfile, _Pool] = {}


_clients = _Clients()


def _after_fork() -> None:
    # Parent threads/locks do not survive fork. Never acquire a parent pool's lock.
    global _clients
    _clients = _Clients()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


def _dispose(
    state: _Clients, profile: VaultProfile, pool: _Pool, connection: VaultHTTP | None
) -> None:
    if state is not _clients:
        return
    try:
        if connection is not None:
            connection.close()
    finally:
        with state.lock:
            if state.pools.get(profile) is pool:
                pool.total -= 1
                if pool.total == 0:
                    del state.pools[profile]


def _abandon_closed_owner(pool: _Pool, owner: LoopClient) -> None:
    # Called under the metadata lock only after its loop has irrevocably closed.
    # This releases our references, not sockets: application shutdown MUST await
    # aclose before closing a loop to guarantee operating-system resource cleanup.
    if pool.async_clients.get(owner.loop) is not owner:
        return
    if pool.async_leader is owner and pool.flight is not None:
        _complete_auth(pool, pool.generation, pool.flight, None, True, abandoned=True)
    del pool.async_clients[owner.loop]
    pool.total -= max(1, owner.active)


def _ask_idle_owner_to_retire(pool: _Pool) -> None:
    # Called under the registry lock. Request at most one retirement; only a live
    # owner's own loop confirms the client is idle and actually closes transport.
    if any(item.eviction_requested for item in pool.async_clients.values()):
        return
    for item in pool.async_clients.values():
        if (
            not item.disposal_failed
            and not item.active
            and item.loop.is_running()
            and item.schedule_close(only_if_idle=True)
        ):
            item.eviction_requested = True
            return


def _get_pool(state: _Clients, profile: VaultProfile) -> _Pool:
    # Check the matching pool, and sweep the (bounded) registry only under profile
    # pressure. Never drive an abandoned transport from a new thread/event loop.
    for name in tuple(state.pools) if len(state.pools) >= _MAX_PROFILES else (profile,):
        existing = state.pools.get(name)
        if existing is None:
            continue
        for owner in tuple(existing.async_clients.values()):
            if owner.loop.is_closed():
                _abandon_closed_owner(existing, owner)
        if not existing.total:
            del state.pools[name]
    pool = state.pools.get(profile)
    if pool is None:
        if len(state.pools) >= _MAX_PROFILES:
            raise ConfigurationError("Too many active Vault profiles; close unused profiles.")
        pool = state.pools[profile] = _Pool(state)
    return pool


def close_vault_clients(profile: VaultProfile | None = None) -> None:
    """Forget cached tokens and retire connections without revoking in-flight tokens."""
    state = _clients
    discarded: list[tuple[VaultProfile, _Pool, VaultHTTP]] = []
    with state.lock:
        if profile is None:
            entries = tuple(state.pools.items())
        elif (pool := state.pools.get(profile)) is not None:
            entries = ((profile, pool),)
        else:
            return
        for name, pool in entries:
            pool.generation += 1
            pool.token = None
            pool.failures = 0
            pool.retry_at = 0.0
            pool.changed.notify_all()
            for async_client in tuple(pool.async_clients.values()):
                if not async_client.schedule_close():
                    _abandon_closed_owner(pool, async_client)
            if pool.total == 0:
                del state.pools[name]
            discarded.extend((name, pool, conn) for conn in pool.idle)
            pool.idle.clear()
    for name, pool, connection in discarded:
        _dispose(state, name, pool, connection)


def _new_client(profile: VaultProfile) -> VaultHTTP:
    try:
        from ._vault_http import VaultHTTP
    except ModuleNotFoundError as exc:
        if exc.name not in {"hvac", "requests"}:
            raise
        raise ConfigurationError("Install django-cryptic-fields[vault] to use Transit.") from None
    return VaultHTTP(profile)


def _claim_auth(pool: _Pool, generation: int, now: float) -> str | Future[None] | None:
    """Called under the short profile lock. Future carries no token or exception."""
    if generation != pool.generation:
        raise RetryableTransportError("Vault AppRole profile was reset.")
    if pool.token is not None and now < pool.token.refresh_at:
        return pool.token.value
    if now < pool.retry_at:
        error = RetryableTransportError if pool.retryable else BackendUnavailableError
        raise error("Vault AppRole login is in backoff.")
    if pool.flight is not None:
        return pool.flight
    pool.flight = Future()
    return None


def _complete_auth(
    pool: _Pool,
    generation: int,
    flight: Future[None],
    lease: _TokenLease | None,
    retryable: bool,
    *,
    abandoned: bool,
) -> tuple[str | None, bool]:
    """Publish once to both thread and event-loop waiters, never a partial lease."""
    if pool.flight is not flight:
        # An abandoned owner's delayed finally must not finish its successor.
        return None, True
    pool.flight = None
    pool.async_leader = None
    if generation == pool.generation and not abandoned:
        finished = monotonic()
        if lease is not None and finished >= lease.refresh_at:
            lease = None
            retryable = True
        pool.token = lease
        if lease is None:
            pool.retry_at = finished + min(30, 2**pool.failures)
            pool.failures = min(5, pool.failures + 1)
            pool.retryable = retryable
        else:
            pool.retry_at = 0.0
            pool.failures = 0
    else:
        lease = None
        retryable = True
    pool.changed.notify_all()
    flight.set_result(None)
    return lease.value if lease is not None else None, retryable


def _lease(started: float, token: str, duration: int) -> _TokenLease:
    return _TokenLease(token, started + duration - min(30, duration / 2))


def _authentication_token(
    state: _Clients,
    profile: VaultProfile,
    pool: _Pool,
    generation: int,
    client: VaultHTTP,
    role: VaultAppRole,
) -> str:
    deadline = monotonic() + 2 * profile.timeout
    with pool.changed:
        while True:
            now = monotonic()
            decision = _claim_auth(pool, generation, now)
            if isinstance(decision, str):
                return decision
            if decision is None:
                flight = pool.flight
                assert flight is not None
                break
            before_timeout = deadline - now
            if before_timeout <= 0 or not pool.changed.wait(before_timeout):
                raise RetryableTransportError("Timed out waiting for Vault AppRole login.")

    lease = None
    result = None
    retryable = False
    try:
        lease = _lease(now, *client.login(role))
    except RetryableTransportError:
        retryable = True
    except BackendUnavailableError:
        pass
    finally:
        if state is _clients:
            with pool.changed:
                result, retryable = _complete_auth(
                    pool, generation, flight, lease, retryable, abandoned=False
                )
    if result is not None:
        return result
    error = RetryableTransportError if retryable else BackendUnavailableError
    raise error("Vault AppRole login failed.")


@contextmanager
def _borrow(profile: VaultProfile) -> Generator[VaultHTTP, None, None]:
    state = _clients
    with state.lock:
        pool = _get_pool(state, profile)
        generation = pool.generation
        if pool.idle:
            connection = pool.idle.pop()
        else:
            if pool.total >= _MAX_CLIENTS:
                # A synchronous caller cannot safely drive or wait on a foreign
                # event loop. Ask an idle transport's owner to retire it; no implicit
                # retry and no new connection until the slot is actually released.
                _ask_idle_owner_to_retire(pool)
                raise RetryableTransportError("Vault Transit client pool is busy.")
            pool.total += 1
            connection = None
    try:
        if connection is None:
            connection = _new_client(profile)
        if profile.approle is not None:
            connection.set_token(
                _authentication_token(state, profile, pool, generation, connection, profile.approle)
            )
        yield connection
    finally:
        if connection is not None and profile.approle is not None:
            connection.set_token(None)
        reuse = False
        if connection is not None and state is _clients:
            with state.lock:
                if pool.generation == generation:
                    pool.idle.append(connection)
                    reuse = True
        if not reuse:
            _dispose(state, profile, pool, connection)


class VaultTransitBackend:
    """Native Vault ciphertext bytes using one pre-provisioned non-derived Transit key."""

    __slots__ = ("_key", "_max_batch_bytes", "_max_batch_items", "_mount", "_profile")

    def __init__(
        self,
        profile: VaultProfile,
        *,
        key: str,
        mount: str = "transit",
        max_batch_items: int = 128,
        max_batch_bytes: int = 256 * 1024,
    ) -> None:
        from ._vault_batch import MAX_BATCH_BYTES, MAX_BATCH_ITEMS

        if not isinstance(profile, VaultProfile):
            raise ConfigurationError("A VaultProfile is required.")
        if any(not isinstance(s, str) or not _SEGMENT.fullmatch(s) for s in (key, mount)):
            raise ConfigurationError("Invalid Vault key or mount name.")
        if type(max_batch_items) is not int or not 1 <= max_batch_items <= MAX_BATCH_ITEMS:
            raise ConfigurationError("Invalid Vault maximum batch item count.")
        if type(max_batch_bytes) is not int or not 1 <= max_batch_bytes <= MAX_BATCH_BYTES:
            raise ConfigurationError("Invalid Vault maximum batch body size.")
        self._max_batch_items = max_batch_items
        self._max_batch_bytes = max_batch_bytes
        self._profile, self._mount, self._key = profile, mount, key

    @staticmethod
    def _preflight_envelope_ciphertext(ciphertext: bytes) -> None:
        if not isinstance(ciphertext, bytes):
            raise TypeError("Ciphertext must be bytes.")
        if not _is_native_token(ciphertext):
            raise InvalidCiphertextError("Invalid Vault ciphertext format.")

    def _preflight_envelope_batch(self, values: tuple[bytes, ...], *, encrypt: bool) -> None:
        from ._vault_batch import preflight

        preflight(values, self._max_batch_bytes, encrypt)

    def encrypt(self, plaintext: bytes) -> bytes:
        value = _encrypt_input(plaintext)
        with _borrow(self._profile) as client:
            token = client.call(self._mount, self._key, value, True)
        return _encrypt_output(token)

    def decrypt(self, ciphertext: bytes) -> bytes:
        self._preflight_envelope_ciphertext(ciphertext)
        value = ciphertext.decode("ascii")
        with _borrow(self._profile) as client:
            encoded = client.call(self._mount, self._key, value, False)
        return _decrypt_output(encoded)

    async def aencrypt(self, plaintext: bytes) -> bytes:
        from ._vault_async import call

        return _encrypt_output(
            await call(self._profile, self._mount, self._key, _encrypt_input(plaintext), True)
        )

    async def adecrypt(self, ciphertext: bytes) -> bytes:
        from ._vault_async import call

        self._preflight_envelope_ciphertext(ciphertext)
        return _decrypt_output(
            await call(self._profile, self._mount, self._key, ciphertext.decode("ascii"), False)
        )

    def encrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
        return self._many(plaintexts, True)

    def decrypt_many(self, ciphertexts: Sequence[bytes]) -> list[bytes]:
        return self._many(ciphertexts, False)

    async def aencrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
        return await self._amany(plaintexts, True)

    async def adecrypt_many(self, ciphertexts: Sequence[bytes]) -> list[bytes]:
        return await self._amany(ciphertexts, False)

    def _many(self, values: Sequence[bytes], encrypt: bool) -> list[bytes]:
        from ._vault_batch import plan

        result: list[bytes] = []
        for batch in plan(values, self._max_batch_items, self._max_batch_bytes, encrypt):
            try:
                with _borrow(self._profile) as client:
                    result.extend(client.batch(self._mount, self._key, batch))
                continue
            except RetryableTransportError:
                reason = BatchFailureReason.RETRYABLE_TRANSPORT
            except BackendUnavailableError:
                reason = BatchFailureReason.BACKEND_UNAVAILABLE
            # Transport.batch maps errors at/after dispatch to the real chunk.
            # Pool, opening, handoff and AppRole failures have attempted no items.
            raise BatchOperationError((), reason=reason)
        return result

    async def _amany(self, values: Sequence[bytes], encrypt: bool) -> list[bytes]:
        from asyncio import TimeoutError, to_thread, wait_for

        from ._vault_async import batch_call
        from ._vault_batch import plan

        # Snapshot mutable builtins before yielding. Custom sequences are
        # materialized by plan() in the worker under the same planning deadline.
        if type(values) is list or type(values) is tuple:
            values = tuple(values)
            if not values:
                return []
        # Whole-input local format/size preflight can process many items. Never
        # run that work in an ASGI event loop; the worker performs no Vault I/O.
        timed_out = False
        frozen = None
        try:
            frozen = await wait_for(
                to_thread(plan, values, self._max_batch_items, self._max_batch_bytes, encrypt),
                self._profile.timeout,
            )
        except TimeoutError:
            timed_out = True
        if timed_out:
            # Nothing has been sent yet. Do not invent attempted indices.
            raise BatchOperationError((), reason=BatchFailureReason.RETRYABLE_TRANSPORT)
        assert frozen is not None
        result: list[bytes] = []
        for batch in frozen:
            try:
                result.extend(await batch_call(self._profile, self._mount, self._key, batch))
                continue
            except RetryableTransportError:
                reason = BatchFailureReason.RETRYABLE_TRANSPORT
            except BackendUnavailableError:
                reason = BatchFailureReason.BACKEND_UNAVAILABLE
            # Transport.batch maps errors at/after dispatch to the real chunk.
            # Pool, opening, handoff and AppRole failures have attempted no items.
            raise BatchOperationError((), reason=reason)
        return result


async def aclose_vault_clients(profile: VaultProfile | None = None) -> None:
    """Drain and close async transports on the running loop before shutting it down."""
    from ._vault_async import close

    await close(profile)


def _encrypt_input(plaintext: bytes) -> str:
    if not isinstance(plaintext, bytes):
        raise TypeError("Plaintext must be bytes.")
    return base64.b64encode(plaintext).decode("ascii")


def _encrypt_output(token: str) -> bytes:
    if token.isascii():
        data = token.encode("ascii")
        if _is_native_token(data):
            return data
    raise BackendUnavailableError("Vault returned an invalid ciphertext response.")


def _decrypt_output(encoded: str) -> bytes:
    result = _decode_canonical(encoded)
    if result is not None:
        return result
    raise BackendUnavailableError("Vault returned an invalid plaintext response.")
