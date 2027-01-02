"""Optional Vault Transit backend; importing or configuring it opens no HTTP client.

Profiles own process-local authentication and connection state. Async
transports belong to their event loop.
"""

from __future__ import annotations

import base64
import os
import re
from asyncio import TimeoutError, to_thread, wait_for
from binascii import Error as Base64Error
from collections.abc import Callable, Generator, Sequence
from concurrent.futures import Future
from contextlib import contextmanager
from dataclasses import dataclass, field
from threading import Condition, Lock
from time import monotonic
from typing import TYPE_CHECKING, TypeVar
from urllib.parse import urlsplit

from ._bytes import base_bytes, is_bytes
from ._pqc_policy import InsecureFallbacks, resolve_pqc_policy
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

    from ._vault_async import LoopClient, _Donation
    from ._vault_batch import _Plan
    from ._vault_http import VaultHTTP

_SEGMENT = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*")
_ORIGIN = re.compile(r"https://(?:[A-Za-z0-9.-]+|\[[A-Fa-f0-9:]+\])(?::[0-9]+)?")
_LOCAL_HTTP_ORIGIN = re.compile(r"http://(?:127\.0\.0\.1|\[::1\])(?::[0-9]+)?")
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
    """Explicit AppRole credentials and authentication mount.

    The SecretID must permit repeated login for the application's authentication
    lifecycle. DCF does not issue replacement SecretIDs.
    """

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
    """Configure one trusted Vault origin, authentication method, and timeout in seconds.

    Supply exactly one static token or AppRole configuration. The address must be
    an HTTPS origin without a path; strict policy can explicitly allow literal
    loopback HTTP. An optional CA bundle is an absolute HTTPS trust-file path.
    Profiles bind transport and authentication to the configured PQC policy.
    Construct a new profile when enabling strict mode on a relaxed profile or
    changing its accepted exceptions; an existing strict profile with no
    exceptions remains strict if the flag is disabled. Construction does not
    open a client or authenticate with Vault.
    """

    address: str
    token: str | None = field(default=None, repr=False)
    approle: VaultAppRole | None = field(default=None, repr=False)
    namespace: str | None = None
    ca_bundle: str | None = None
    timeout: float = 5.0
    # Auth leases and both HTTP pools must not cross this policy boundary.
    _strict_pqc: bool = field(init=False, repr=False)
    _pqc_fallbacks: frozenset[InsecureFallbacks] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        strict, fallbacks = resolve_pqc_policy()
        if strict and type(self.address) is not str:
            raise ConfigurationError("Strict Vault requires a built-in string address.")
        if not isinstance(self.address, str) or not (
            _ORIGIN.fullmatch(self.address)
            or (
                strict
                and InsecureFallbacks.NO_TLS_VAULT in fallbacks
                and _LOCAL_HTTP_ORIGIN.fullmatch(self.address)
            )
        ):
            raise ConfigurationError(
                "Vault address must be an HTTPS origin without a path, except explicitly "
                "accepted strict-mode literal loopback HTTP."
            )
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
        if self.ca_bundle is not None:
            if self._uses_plaintext:
                raise ConfigurationError("A Vault CA bundle requires HTTPS.")
            if not isinstance(self.ca_bundle, str) or not os.path.isabs(self.ca_bundle):
                raise ConfigurationError("Vault CA bundle must be an absolute path.")
        if (
            isinstance(self.timeout, bool)
            or not isinstance(self.timeout, (float, int))
            or not 0 < self.timeout <= 300
        ):
            raise ConfigurationError(
                "Vault timeout must be a positive number of at most 300 seconds."
            )

        if strict:
            if type(self) is not VaultProfile:
                raise ConfigurationError("Strict Vault requires the built-in VaultProfile.")
            if not self._uses_plaintext:
                from ._pqc_tls import require_strict_tls_support

                # Local capability only; no Vault I/O or credentials.
                require_strict_tls_support(fallbacks=fallbacks)
        object.__setattr__(self, "_strict_pqc", strict)
        object.__setattr__(self, "_pqc_fallbacks", fallbacks)

    @property
    def _uses_plaintext(self) -> bool:
        return self.address.startswith("http://")

    def _matches_loopback_origin(self, url: str) -> bool:
        # Validate the final URL at dispatch, not just the configured origin.
        # Neither an alternate spelling nor another port/scheme is permitted.
        if not self._uses_plaintext:
            return False
        try:
            candidate = urlsplit(url)
            origin = urlsplit(self.address)
            return (
                _LOCAL_HTTP_ORIGIN.fullmatch(f"{candidate.scheme}://{candidate.netloc}") is not None
                and candidate.hostname == origin.hostname
                and (candidate.port if candidate.port is not None else 80)
                == (origin.port if origin.port is not None else 80)
            )
        except ValueError:
            return False

    def _require_strict(self, fallbacks: frozenset[InsecureFallbacks] | None = None) -> None:
        if type(self) is not VaultProfile or self._strict_pqc is not True:
            raise ConfigurationError(
                "Construct a new VaultProfile with DCF_FORCE_NIST_PQC_GUIDANCE enabled."
            )

        if fallbacks is None:
            _, fallbacks = resolve_pqc_policy()
        if self._pqc_fallbacks != fallbacks:
            raise ConfigurationError(
                "Vault insecure fallback policy changed; construct a new VaultProfile."
            )

    def _require_current_policy(self) -> None:
        # Never upgrade or weaken an old connection/lease in place. An existing
        # strict profile with no exceptions keeps its strict transport if the flag
        # is disabled. A relaxed profile cannot outlive its explicit acceptance.
        strict, fallbacks = resolve_pqc_policy()
        if strict or self._strict_pqc:
            VaultProfile._require_strict(self, fallbacks)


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
        self.failed_sync_closes = 0  # terminal, counted in total until process exit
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
    state: _Clients,
    profile: VaultProfile,
    pool: _Pool,
    connection: VaultHTTP | None,
    *,
    recipient: LoopClient | None = None,
    donor: _Donation | None = None,
) -> bool:
    """Retire one slot, or donate it only on a confirmed physical close."""
    if state is not _clients:
        return True  # never touch an inherited transport or lock in the child
    closed = True
    if connection is not None:
        try:
            connection.close()
        except Exception:  # noqa: BLE001 - retain no transport exception or credentials
            closed = False
    with state.lock:
        _record_disposal(state, profile, pool, closed=closed, recipient=recipient, donor=donor)
    return closed


def _record_disposal(
    state: _Clients,
    profile: VaultProfile,
    pool: _Pool,
    *,
    closed: bool,
    recipient: LoopClient | None = None,
    donor: _Donation | None = None,
) -> None:
    # Metadata lock held. Only the unfinished donation's owner may resolve it.
    if state.pools.get(profile) is not pool:
        return
    if recipient is not None:
        assert donor is not None
        if donor not in recipient.retirements:
            return
        before = recipient.slots
        recipient.retirements.remove(donor)
        if pool.async_clients.get(recipient.loop) is recipient:
            pool.total += recipient.slots - before
        else:
            pool.total -= 1
    else:
        pool.total -= 1
    if not closed:
        pool.failed_sync_closes += 1
        pool.total += 1
    if pool.total == 0:
        del state.pools[profile]


def _pool_full(pool: _Pool) -> None:
    if pool.failed_sync_closes >= _MAX_CLIENTS:
        raise BackendUnavailableError("Vault capacity is quarantined after a failed close.")
    _ask_idle_owner_to_retire(pool)
    raise RetryableTransportError("Vault Transit client pool is busy.")


def _abandon_closed_owner(pool: _Pool, owner: LoopClient) -> None:
    # Called under the metadata lock only after its loop has irrevocably closed.
    # This releases our references, not sockets: application shutdown MUST await
    # aclose before closing a loop to guarantee operating-system resource cleanup.
    if pool.async_clients.get(owner.loop) is not owner:
        return
    if pool.async_leader is owner and pool.flight is not None:
        _complete_auth(pool, pool.generation, pool.flight, None, True, abandoned=True)
    owner.abandon_queued_donors()
    del pool.async_clients[owner.loop]
    # Detached worker threads still own their retiring sync slots. They will
    # either release them or record a terminal close failure themselves.
    pool.total -= owner.slots - len(owner.retirements)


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
    """Discard cached tokens and retire process-local connections for one profile or all profiles.

    In-flight tokens are not revoked. The function closes idle sync connections
    and schedules async transports for closure on their owning loops;
    failed sync closure raises BackendUnavailableError. Use
    aclose_vault_clients() on each running loop before shutting it down.
    """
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
    with state.lock:
        if any(pool.failed_sync_closes for _, pool in entries):
            raise BackendUnavailableError("Could not close the Vault HTTP transport.")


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
    abandoned = False
    try:
        VaultProfile._require_current_policy(profile)
        lease = _lease(now, *client.login(role))
    except ConfigurationError:
        abandoned = True  # Never record a policy refusal as a failed AppRole login.
        raise
    except RetryableTransportError:
        retryable = True
    except BackendUnavailableError:
        pass
    finally:
        if state is _clients:
            with pool.changed:
                result, retryable = _complete_auth(
                    pool, generation, flight, lease, retryable, abandoned=abandoned
                )
    if result is not None:
        return result
    error = RetryableTransportError if retryable else BackendUnavailableError
    raise error("Vault AppRole login failed.")


@dataclass(frozen=True, slots=True)
class _BorrowedGeneration:
    state: _Clients
    pool: _Pool
    generation: int

    def check(self) -> None:
        # Bounded observation, never hold the metadata lock over transport I/O.
        # An already dispatched request is not revoked. Refuse later chunks.
        with self.state.lock:
            if self.state is not _clients or self.pool.generation != self.generation:
                raise RetryableTransportError("Vault profile was reset.")


@contextmanager
def _borrow_connection(
    profile: VaultProfile,
) -> Generator[tuple[VaultHTTP, _BorrowedGeneration], None, None]:
    VaultProfile._require_current_policy(profile)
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
                _pool_full(pool)
            pool.total += 1
            connection = None
    operation_failed = True
    try:
        if connection is None:
            connection = _new_client(profile)
        if profile.approle is not None:
            connection.set_token(
                _authentication_token(state, profile, pool, generation, connection, profile.approle)
            )
        VaultProfile._require_current_policy(profile)
        borrowed = _BorrowedGeneration(state, pool, generation)
        if profile._strict_pqc:
            borrowed.check()
        yield connection, borrowed
        operation_failed = False
    finally:
        if connection is not None and profile.approle is not None:
            connection.set_token(None)
        reuse = False
        if connection is not None and state is _clients:
            with state.lock:
                if pool.generation == generation:
                    pool.idle.append(connection)
                    reuse = True
        if not reuse and not _dispose(state, profile, pool, connection) and not operation_failed:
            raise BackendUnavailableError("Could not close the Vault HTTP transport.")


@contextmanager
def _borrow(profile: VaultProfile) -> Generator[VaultHTTP, None, None]:
    with _borrow_connection(profile) as (connection, _):
        yield connection


class VaultTransitBackend:
    """Encrypt and decrypt native Vault Transit tokens with a pre-provisioned key.

    Specify the trusted profile, key name, and Transit mount. Provision the
    non-derived key in advance; grant update, not create, on its encrypt endpoint
    to prevent Vault from automatically creating a missing key. DCF exposes no
    explicit key creation, rotation, or retirement API.

    Native tokens are bytes, not DCF envelopes. Each batch request has item-count
    and body-byte limits. Validate items before dispatch, split requests as needed,
    and preserve input order without returning partial results on error. Strict
    policy checks the TLS profile and approved key metadata at use time.
    """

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
        VaultProfile._require_current_policy(profile)
        if profile._strict_pqc and type(self) is not VaultTransitBackend:
            raise ConfigurationError("Strict Vault requires the built-in VaultTransitBackend.")
        if any(not isinstance(s, str) or not _SEGMENT.fullmatch(s) for s in (key, mount)):
            raise ConfigurationError("Invalid Vault key or mount name.")
        if type(max_batch_items) is not int or not 1 <= max_batch_items <= MAX_BATCH_ITEMS:
            raise ConfigurationError("Invalid Vault maximum batch item count.")
        if type(max_batch_bytes) is not int or not 1 <= max_batch_bytes <= MAX_BATCH_BYTES:
            raise ConfigurationError("Invalid Vault maximum batch body size.")
        self._max_batch_items = max_batch_items
        self._max_batch_bytes = max_batch_bytes
        self._profile, self._mount, self._key = profile, mount, key

    def _require_strict_profile(self) -> None:
        """Check already-constructed registry routes without touching TLS or Vault."""
        if type(self) is not VaultTransitBackend:
            raise ConfigurationError("Strict Vault requires the built-in VaultTransitBackend.")
        VaultProfile._require_strict(self._profile)

    def _require_current_policy(self) -> None:
        profile = self._profile
        VaultProfile._require_current_policy(profile)
        if profile._strict_pqc:
            VaultTransitBackend._require_strict_profile(self)

    def _preflight_envelope_ciphertext(self, ciphertext: bytes) -> None:
        if not is_bytes(ciphertext):
            raise TypeError("Ciphertext must be bytes.")
        ciphertext = base_bytes(ciphertext)
        VaultTransitBackend._require_current_policy(self)
        if self._profile._strict_pqc:
            # Refuse a malformed or out-of-range version locally, before doing
            # any Base64 decoding or opening a connection / acquiring a token.
            from ._vault_pqc import ciphertext_version

            try:
                ciphertext_version(ciphertext)
            except BackendUnavailableError:
                pass
            else:
                if _is_native_token(ciphertext):
                    return
            raise InvalidCiphertextError("Invalid Vault ciphertext format.")
        if not _is_native_token(ciphertext):
            raise InvalidCiphertextError("Invalid Vault ciphertext format.")

    def _envelope_batch_item_bound(self, length: int, index: int, *, encrypt: bool) -> int | None:
        from ._vault_batch import item_response_bound

        # Strict encrypt pins a version after reading metadata. Allow for the
        # longest admissible version even though preflight performs no I/O.
        return item_response_bound(
            length,
            index,
            self._max_batch_bytes,
            "encrypt" if encrypt else "decrypt",
            2**31 - 1 if encrypt and self._profile._strict_pqc else None,
        )

    def _envelope_batch_group_fits(self, lengths: tuple[int, ...], *, encrypt: bool) -> bool:
        from ._vault_batch import fits_group

        return fits_group(
            lengths,
            self._max_batch_items,
            self._max_batch_bytes,
            "encrypt" if encrypt else "decrypt",
            2**31 - 1 if encrypt and self._profile._strict_pqc else None,
        )

    def _preflight_envelope_batch(self, values: tuple[bytes, ...], *, encrypt: bool) -> None:
        from ._vault_batch import preflight

        VaultTransitBackend._require_current_policy(self)
        preflight(values, self._max_batch_bytes, encrypt)
        if self._profile._strict_pqc and not encrypt:
            from ._vault_pqc import versions_for_decrypt

            versions_for_decrypt(values)

    def _decrypt_input(self, ciphertext: bytes) -> str:
        if not is_bytes(ciphertext):
            raise TypeError("Ciphertext must be bytes.")
        value = base_bytes(ciphertext)
        self._preflight_envelope_ciphertext(value)
        return value.decode("ascii")

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypt bytes with the configured Transit key and return the native ciphertext token."""
        VaultTransitBackend._require_current_policy(self)
        value = _encrypt_input(plaintext)
        with _borrow(self._profile) as client:
            token = client.call(self._mount, self._key, value, True)
        return _encrypt_output(token)

    def decrypt(self, ciphertext: bytes) -> bytes:
        """Decrypt a native Transit token using the configured key; reject malformed tokens."""
        VaultTransitBackend._require_current_policy(self)
        value = self._decrypt_input(ciphertext)
        with _borrow(self._profile) as client:
            encoded = client.call(self._mount, self._key, value, False)
        return _decrypt_output(encoded)

    async def aencrypt(self, plaintext: bytes) -> bytes:
        """Encrypt bytes using the running event loop's native Vault HTTP transport."""
        from ._vault_async import call

        VaultTransitBackend._require_current_policy(self)
        # Only the local wire codecs use the executor, never the loop-owned HTTP
        # transport. Cancelled or failed preparation sends nothing to Vault.
        if not is_bytes(plaintext):
            raise TypeError("Plaintext must be bytes.")
        value = await _scalar_codec(_encrypt_input, plaintext, self._profile.timeout)
        VaultTransitBackend._require_current_policy(self)
        token = await call(self._profile, self._mount, self._key, value, True)
        return await _scalar_codec(_encrypt_output, token, self._profile.timeout)

    async def adecrypt(self, ciphertext: bytes) -> bytes:
        """Decrypt a native token using the running event loop's native Vault HTTP transport."""
        from ._vault_async import call

        VaultTransitBackend._require_current_policy(self)
        if not is_bytes(ciphertext):
            raise TypeError("Ciphertext must be bytes.")
        value = await _scalar_codec(self._decrypt_input, ciphertext, self._profile.timeout)
        VaultTransitBackend._require_current_policy(self)
        encoded = await call(self._profile, self._mount, self._key, value, False)
        return await _scalar_codec(_decrypt_output, encoded, self._profile.timeout)

    def encrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
        """Encrypt a sequence of bytes in order, splitting requests to fit the wire budget."""
        VaultTransitBackend._require_current_policy(self)
        return self._many(plaintexts, True)

    def decrypt_many(self, ciphertexts: Sequence[bytes]) -> list[bytes]:
        """Decrypt native tokens in order, splitting requests and returning no partial results."""
        VaultTransitBackend._require_current_policy(self)
        return self._many(ciphertexts, False)

    def rewrap(self, ciphertext: bytes, *, source_version: int, target_version: int) -> bytes:
        """Rewrap one native Transit token through rewrap_many(); no plaintext is returned."""
        try:
            return self.rewrap_many(
                (ciphertext,), source_version=source_version, target_version=target_version
            )[0]
        except BatchOperationError as exc:
            reason = exc.reason
        if reason is BatchFailureReason.INVALID_CIPHERTEXT:
            raise InvalidCiphertextError("Invalid source Transit ciphertext.")
        if reason is BatchFailureReason.RETRYABLE_TRANSPORT:
            raise RetryableTransportError("Vault rewrap temporarily unavailable.")
        raise BackendUnavailableError("Vault rewrap could not be completed.")

    def rewrap_many(
        self, ciphertexts: Sequence[bytes], *, source_version: int, target_version: int
    ) -> list[bytes]:
        """Rewrap a bounded sequence of raw native tokens within one AES-256-GCM Transit key.

        Specify native Transit versions, not DCF envelope route versions. The source
        must be older than the target. At metadata approval the target must be latest;
        each request and response pins that version. Nonempty input requires the
        rewrap and metadata ACL permissions. Derived or convergent keys, context, AAD,
        and padding are unsupported. Strict policy requires authoritative historical
        key-version type evidence and refuses the operation if it is unavailable.

        Return native tokens in input order, without plaintext or partial results.
        This operation does not rotate or retire the key.
        """
        from ._vault_batch import rewrap_plan

        profile, mount, key = self._profile, self._mount, self._key
        if (
            type(self) is not VaultTransitBackend
            or type(profile) is not VaultProfile
            or any(type(name) is not str or not _SEGMENT.fullmatch(name) for name in (mount, key))
        ):
            raise ConfigurationError("Native rewrap requires a built-in Vault backend and profile.")
        VaultProfile._require_current_policy(profile)
        frozen = rewrap_plan(
            ciphertexts,
            self._max_batch_items,
            self._max_batch_bytes,
            source_version,
            target_version,
        )
        result: list[bytes] = []
        if not frozen.values:
            return result
        with _batch_connection_errors(), _borrow_connection(profile) as (client, borrowed):
            borrowed.check()
            client.approve_rewrap(mount, key, source_version, target_version)
            for batch in frozen:
                borrowed.check()
                result.extend(client.batch(mount, key, batch))
        return result

    async def aencrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
        """Asynchronously encrypt a sequence with the same order and wire limits as encrypt_many()."""
        VaultTransitBackend._require_current_policy(self)
        return await self._amany(plaintexts, True)

    async def adecrypt_many(self, ciphertexts: Sequence[bytes]) -> list[bytes]:
        """Asynchronously decrypt a sequence with the same order and wire limits as decrypt_many()."""
        VaultTransitBackend._require_current_policy(self)
        return await self._amany(ciphertexts, False)

    def _plan_batch(self, values: Sequence[bytes], encrypt: bool) -> tuple[_Plan, frozenset[int]]:
        from ._vault_batch import plan

        frozen = plan(values, self._max_batch_items, self._max_batch_bytes, encrypt)
        if self._profile._strict_pqc and not encrypt:
            from ._vault_pqc import versions_for_decrypt

            return frozen, versions_for_decrypt(frozen.values)
        return frozen, frozenset()

    def _many(self, values: Sequence[bytes], encrypt: bool) -> list[bytes]:
        VaultTransitBackend._require_current_policy(self)
        frozen, versions = self._plan_batch(values, encrypt)
        result: list[bytes] = []
        if not frozen.values:
            return result
        with _batch_connection_errors():
            if self._profile._strict_pqc:
                # The verified metadata and every chunk use the same auth lease.
                with _borrow_connection(self._profile) as (client, borrowed):
                    approved = client.approved_key_version(self._mount, self._key, versions)
                    if encrypt:
                        frozen = _pin_plan(frozen, approved)
                    for batch in frozen:
                        borrowed.check()
                        result.extend(client.batch(self._mount, self._key, batch))
            else:
                for batch in frozen:
                    with _borrow(self._profile) as client:
                        result.extend(client.batch(self._mount, self._key, batch))
        return result

    async def _amany(self, values: Sequence[bytes], encrypt: bool) -> list[bytes]:
        from ._vault_async import batch_call, strict_batch_call

        VaultTransitBackend._require_current_policy(self)
        # Snapshot mutable builtins before yielding. Custom sequences are
        # materialized by plan() in the worker under the same planning deadline.
        if type(values) is list or type(values) is tuple:
            values = tuple(values)
            if not values:
                return []
        # Whole-input local format/size preflight can process many items. Never
        # run that work in an ASGI event loop; the worker performs no Vault I/O.
        timed_out = False
        prepared = None
        try:
            prepared = await wait_for(
                to_thread(self._plan_batch, values, encrypt),
                self._profile.timeout,
            )
        except TimeoutError:
            timed_out = True
        if timed_out:
            # Nothing has been sent yet. Do not invent attempted indices.
            raise BatchOperationError((), reason=BatchFailureReason.RETRYABLE_TRANSPORT)
        assert prepared is not None
        frozen, versions = prepared
        result: list[bytes] = []
        if not frozen.values:
            return result
        with _batch_connection_errors():
            if self._profile._strict_pqc:
                return await strict_batch_call(
                    self._profile, self._mount, self._key, frozen, versions
                )
            for batch in frozen:
                result.extend(await batch_call(self._profile, self._mount, self._key, batch))
        return result


@contextmanager
def _batch_connection_errors() -> Generator[None, None, None]:
    # Transport.batch maps errors at/after dispatch to the real chunk. Pool,
    # auth, and metadata failures have no attributable attempted crypto items.
    try:
        yield
        return
    except RetryableTransportError:
        reason = BatchFailureReason.RETRYABLE_TRANSPORT
    except BackendUnavailableError:
        reason = BatchFailureReason.BACKEND_UNAVAILABLE
    raise BatchOperationError((), reason=reason)


def _pin_plan(frozen: _Plan, version: int) -> _Plan:
    from ._vault_batch import plan

    # A pinned request carries extra bytes in each JSON row. Revalidate every
    # row and recompute chunk boundaries BEFORE dispatching any Transit POST.
    return plan(frozen.values, frozen.item_limit, frozen.byte_limit, True, key_version=version)


async def aclose_vault_clients(profile: VaultProfile | None = None) -> None:
    """Drain and close async transports for one profile or all profiles on the current running loop."""
    from ._vault_async import close

    await close(profile)


# Small scalar codecs finish faster than an executor round trip. Above 32 KiB,
# even local wire validation can hold the event loop for milliseconds.
_SCALAR_OFFLOAD_BYTES = 32 * 1024
_WireInput = TypeVar("_WireInput", bytes, str)
_WireOutput = TypeVar("_WireOutput", bytes, str)


async def _scalar_codec(
    operation: Callable[[_WireInput], _WireOutput], value: _WireInput, timeout: float
) -> _WireOutput:
    # Admission above guarantees real bytes or JSON string data. Use the actual
    # buffer length, never a length override supplied by a subclass.
    actual: bytes | str = value
    if type(actual) is str:
        size = len(actual)
    elif is_bytes(actual):
        size = bytes.__len__(actual)
    else:
        raise BackendUnavailableError("Invalid Vault wire value.")
    if size < _SCALAR_OFFLOAD_BYTES:
        return operation(value)
    try:
        # A saturated executor must not postpone dispatch indefinitely. The
        # operation only computes bytes; cancellation never triggers Vault I/O.
        return await wait_for(to_thread(operation, value), timeout)
    except TimeoutError:
        pass
    raise RetryableTransportError("Timed out processing a Vault value.")


def _encrypt_input(plaintext: bytes) -> str:
    if not is_bytes(plaintext):
        raise TypeError("Plaintext must be bytes.")
    return base64.b64encode(base_bytes(plaintext)).decode("ascii")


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
