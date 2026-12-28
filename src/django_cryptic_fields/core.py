"""Explicit routing of bytes to local or application-supplied backends."""

import os
from asyncio import to_thread, wrap_future
from collections.abc import Callable, Mapping
from re import compile
from types import MappingProxyType
from typing import Protocol, TypeGuard
from weakref import WeakSet

from ._sync_gate import SyncGate
from .errors import ConfigurationError

_NAME = compile(r"[A-Za-z][A-Za-z0-9._-]{0,62}")


class CryptoBackend(Protocol):
    """A trusted byte-to-byte encryption implementation supplied by the application."""

    def encrypt(self, plaintext: bytes) -> bytes: ...

    def decrypt(self, ciphertext: bytes) -> bytes: ...


class AsyncCryptoBackend(CryptoBackend, Protocol):
    """Optional extension; both async methods have the same contract as the sync pair."""

    async def aencrypt(self, plaintext: bytes) -> bytes: ...

    async def adecrypt(self, ciphertext: bytes) -> bytes: ...


def _has_async(backend: CryptoBackend) -> TypeGuard[AsyncCryptoBackend]:
    return callable(getattr(backend, "aencrypt", None)) and callable(
        getattr(backend, "adecrypt", None)
    )


class _ThreadedBackend:
    """Serialize a sync-only extension, including calls from sync users of this registry."""

    def __init__(self, backend: CryptoBackend) -> None:
        self._backend = backend
        self._gate = SyncGate()
        _threaded_backends.add(self)

    def _call(self, operation: Callable[[bytes], bytes], value: bytes) -> bytes:
        gate = self._gate
        if gate.is_owner():
            return operation(value)
        ready = gate.request(sync=True)
        try:
            ready.result()
            dispatched, result = gate.run(ready, operation, value, sync=True)
            if not dispatched:
                raise RuntimeError("Synchronous backend admission was lost.")
            return result
        finally:
            gate.withdraw(ready)

    async def _acall(self, operation: Callable[[bytes], bytes], value: bytes) -> bytes:
        gate = self._gate
        while True:
            ready = gate.request(sync=False)
            try:
                # Await admission before submitting a worker, never wait on
                # another operation inside that executor.
                await wrap_future(ready)
                dispatched, result = await to_thread(gate.run, ready, operation, value, sync=False)
                if dispatched:
                    return result
                # A sync caller may have acquired priority before this worker
                # started; in that case, rejoin admission without retrying I/O.
            finally:
                gate.withdraw(ready)

    def encrypt(self, plaintext: bytes) -> bytes:
        return self._call(self._backend.encrypt, plaintext)

    def decrypt(self, ciphertext: bytes) -> bytes:
        return self._call(self._backend.decrypt, ciphertext)

    async def aencrypt(self, plaintext: bytes) -> bytes:
        return await self._acall(self._backend.encrypt, plaintext)

    async def adecrypt(self, ciphertext: bytes) -> bytes:
        return await self._acall(self._backend.decrypt, ciphertext)


_threaded_backends: WeakSet[_ThreadedBackend] = WeakSet()


def _after_fork() -> None:
    # A worker holding this lock no longer exists in the child. Only replace
    # our adapter locks; the underlying backend owns its resources' lifecycle.
    for backend in _threaded_backends:
        backend._gate = SyncGate()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


class BackendRegistry:
    """Snapshot of the application's explicit backend mapping.

    Choose the backend from trusted application configuration. This registry does not
    infer it from ciphertext, retry with a different backend, or manage key lifecycles.
    Sync-only extensions are serialized per instance within this registry, including
    aliases. Synchronous callers can take priority before an async worker starts.
    Sync-only extensions must support worker threads (not require thread affinity).
    Share the registry instead of invoking a non-thread-safe backend separately. Cancelling
    an offloaded call before dispatch drops it. After dispatch, cancellation stops waiting
    but the sync operation runs to completion before another call can use the backend.
    """

    __slots__ = ("_backends", "_default")

    def __init__(self, backends: Mapping[str, CryptoBackend], *, default: str) -> None:
        if not isinstance(backends, Mapping):
            raise ConfigurationError("Backends must be a mapping.")
        copied = dict(backends)
        if not copied or any(not self._valid_name(name) for name in copied):
            raise ConfigurationError("Invalid backend name or empty backend mapping.")
        if not self._valid_name(default) or default not in copied:
            raise ConfigurationError("The default backend is not configured.")
        if any(
            not callable(getattr(backend, "encrypt", None))
            or not callable(getattr(backend, "decrypt", None))
            for backend in copied.values()
        ):
            raise ConfigurationError("Every backend must provide encrypt and decrypt.")
        self._default = default
        # Multiple names may intentionally refer to the same (possibly unhashable)
        # extension. Share its adapter so aliases cannot bypass serialization.
        adapters: dict[int, AsyncCryptoBackend] = {}
        routes: dict[str, AsyncCryptoBackend] = {}
        for name, backend in copied.items():
            identity = id(backend)
            if identity not in adapters:
                adapters[identity] = backend if _has_async(backend) else _ThreadedBackend(backend)
            routes[name] = adapters[identity]
        self._backends = MappingProxyType(routes)

    @staticmethod
    def _valid_name(name: object) -> bool:
        return isinstance(name, str) and _NAME.fullmatch(name) is not None

    def _resolve(self, backend: str | None) -> AsyncCryptoBackend:
        name = self._default if backend is None else backend
        if not self._valid_name(name) or name not in self._backends:
            raise ConfigurationError("The requested backend is not configured.")
        return self._backends[name]

    def encrypt(self, plaintext: bytes, *, backend: str | None = None) -> bytes:
        """Encrypt bytes using the chosen backend; a failure is not retried elsewhere."""
        if not isinstance(plaintext, bytes):
            raise TypeError("Plaintext must be bytes.")
        return self._resolve(backend).encrypt(plaintext)

    def decrypt(self, ciphertext: bytes, *, backend: str | None = None) -> bytes:
        """Authenticate and decrypt bytes with the chosen backend only."""
        if not isinstance(ciphertext, bytes):
            raise TypeError("Ciphertext must be bytes.")
        return self._resolve(backend).decrypt(ciphertext)

    async def aencrypt(self, plaintext: bytes, *, backend: str | None = None) -> bytes:
        """Encrypt bytes natively if supported, otherwise off the event loop."""
        if not isinstance(plaintext, bytes):
            raise TypeError("Plaintext must be bytes.")
        return await self._resolve(backend).aencrypt(plaintext)

    async def adecrypt(self, ciphertext: bytes, *, backend: str | None = None) -> bytes:
        """Decrypt bytes through the chosen backend only, with the same errors as decrypt."""
        if not isinstance(ciphertext, bytes):
            raise TypeError("Ciphertext must be bytes.")
        return await self._resolve(backend).adecrypt(ciphertext)
