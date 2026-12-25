"""Optional Vault Transit backend. Importing or configuring it does not open a client."""

from __future__ import annotations

import base64
import os
import re
from binascii import Error as Base64Error
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass, field
from threading import Condition, Lock
from time import monotonic
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from .errors import (
    BackendUnavailableError,
    ConfigurationError,
    InvalidCiphertextError,
    RetryableTransportError,
)

if TYPE_CHECKING:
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
        self.login_in_progress = False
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
            pool.total -= 1
            if pool.total == 0:
                del state.pools[profile]


def close_vault_clients(profile: VaultProfile | None = None) -> None:
    """Forget cached tokens and retire connections without revoking in-flight tokens."""
    state = _clients
    discarded: list[tuple[VaultProfile, _Pool, VaultHTTP]] = []
    with state.lock:
        if profile is None:
            entries = state.pools.items()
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


def _authentication_token(
    state: _Clients,
    profile: VaultProfile,
    pool: _Pool,
    generation: int,
    client: VaultHTTP,
    role: VaultAppRole,
) -> str:
    reset = "Vault AppRole profile was reset."
    deadline = monotonic() + 2 * profile.timeout
    with pool.changed:
        while True:
            if generation != pool.generation:
                raise RetryableTransportError(reset)
            now = monotonic()
            if pool.token is not None and now < pool.token.refresh_at:
                return pool.token.value
            if now < pool.retry_at:
                error = RetryableTransportError if pool.retryable else BackendUnavailableError
                raise error("Vault AppRole login is in backoff.")
            if not pool.login_in_progress:
                pool.login_in_progress = True
                break
            before_timeout = deadline - now
            if before_timeout <= 0 or not pool.changed.wait(before_timeout):
                raise RetryableTransportError("Timed out waiting for Vault AppRole login.")

    # Start the lease clock before the network call so transit time never extends it.
    lease = None
    retryable = False
    current = False
    try:
        token, duration = client.login(role)
        refresh_at = now + duration - min(30, duration / 2)
        lease = _TokenLease(token, refresh_at)
    except RetryableTransportError:
        retryable = True
    except BackendUnavailableError:
        pass
    finally:
        if state is _clients:
            with pool.changed:
                pool.login_in_progress = False
                current = generation == pool.generation
                if current:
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
                pool.changed.notify_all()

    if not current:
        raise RetryableTransportError(reset)
    if lease is not None:
        return lease.value
    error = RetryableTransportError if retryable else BackendUnavailableError
    raise error("Vault AppRole login failed.")


@contextmanager
def _borrow(profile: VaultProfile) -> Generator[VaultHTTP, None, None]:
    state = _clients
    with state.lock:
        pool = state.pools.get(profile)
        if pool is None:
            if len(state.pools) >= _MAX_PROFILES:
                raise ConfigurationError("Too many active Vault profiles; close unused profiles.")
            pool = state.pools[profile] = _Pool(state)
        generation = pool.generation
        if pool.idle:
            connection = pool.idle.pop()
        else:
            if pool.total >= _MAX_CLIENTS:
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

    __slots__ = ("_key", "_mount", "_profile")

    def __init__(self, profile: VaultProfile, *, key: str, mount: str = "transit") -> None:
        if not isinstance(profile, VaultProfile):
            raise ConfigurationError("A VaultProfile is required.")
        if any(not isinstance(s, str) or not _SEGMENT.fullmatch(s) for s in (key, mount)):
            raise ConfigurationError("Invalid Vault key or mount name.")
        self._profile, self._mount, self._key = profile, mount, key

    def encrypt(self, plaintext: bytes) -> bytes:
        if not isinstance(plaintext, bytes):
            raise TypeError("Plaintext must be bytes.")
        with _borrow(self._profile) as client:
            token = client.call(self._mount, self._key, base64.b64encode(plaintext).decode(), True)
        if token.isascii():
            data = token.encode("ascii")
            if _is_native_token(data):
                return data
        raise BackendUnavailableError("Vault returned an invalid ciphertext response.")

    def decrypt(self, ciphertext: bytes) -> bytes:
        if not isinstance(ciphertext, bytes):
            raise TypeError("Ciphertext must be bytes.")
        if not _is_native_token(ciphertext):
            raise InvalidCiphertextError("Invalid Vault ciphertext format.")
        with _borrow(self._profile) as client:
            encoded = client.call(self._mount, self._key, ciphertext.decode("ascii"), False)
        result = _decode_canonical(encoded)
        if result is not None:
            return result
        raise BackendUnavailableError("Vault returned an invalid plaintext response.")
