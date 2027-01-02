"""Route bytes through an explicit, application-owned encryption backend registry."""

import os
from asyncio import to_thread, wrap_future
from collections.abc import Callable, Mapping, Sequence
from functools import partial
from re import compile
from types import MappingProxyType
from typing import Protocol, TypeGuard, TypeVar
from weakref import WeakSet

from ._batch import async_batch, async_batch_values, batch_values, snapshot_batch, sync_batch
from ._bytes import is_bytes
from ._pqc_policy import check_strict_routes, force_nist_pqc_guidance
from ._sync_gate import SyncGate
from .errors import BackendUnavailableError, ConfigurationError

_NAME = compile(r"[A-Za-z][A-Za-z0-9._-]{0,62}")
_Input = TypeVar("_Input")
_Result = TypeVar("_Result")


def _scalar_result(value: object) -> bytes:
    if not is_bytes(value):
        raise BackendUnavailableError("Encryption backend returned a non-bytes result.")
    return value


class CryptoBackend(Protocol):
    """Implement synchronous encryption and decryption of bytes.

    The application owns the backend, its cryptographic guarantees, and its key
    lifecycle. Reject invalid ciphertext instead of substituting an empty value
    or trying another backend.
    """

    def encrypt(self, plaintext: bytes) -> bytes: ...

    def decrypt(self, ciphertext: bytes) -> bytes: ...


class AsyncCryptoBackend(CryptoBackend, Protocol):
    """Optional asynchronous encryption and decryption with the same byte and error contracts."""

    async def aencrypt(self, plaintext: bytes) -> bytes: ...

    async def adecrypt(self, ciphertext: bytes) -> bytes: ...


class BatchCryptoBackend(CryptoBackend, Protocol):
    """Optional synchronous encryption and decryption of byte sequences.

    Return one result per input in the original order, including duplicates, or
    raise without returning partial results. A backend with an async API may run
    concurrent calls; each returned list must remain stable.
    """

    def encrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]: ...

    def decrypt_many(self, ciphertexts: Sequence[bytes]) -> list[bytes]: ...


class AsyncBatchCryptoBackend(AsyncCryptoBackend, Protocol):
    """Optional native async batch pair, independent of synchronous batch support.

    Use the same ordered, complete result contract as BatchCryptoBackend.
    Calls may overlap, so returned lists must remain stable.
    """

    async def aencrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]: ...

    async def adecrypt_many(self, ciphertexts: Sequence[bytes]) -> list[bytes]: ...


def _has_sync_batch(backend: CryptoBackend) -> TypeGuard[BatchCryptoBackend]:
    return callable(getattr(backend, "encrypt_many", None)) and callable(
        getattr(backend, "decrypt_many", None)
    )


def _has_async_batch(backend: AsyncCryptoBackend) -> TypeGuard[AsyncBatchCryptoBackend]:
    return callable(getattr(backend, "aencrypt_many", None)) and callable(
        getattr(backend, "adecrypt_many", None)
    )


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

    def _call(self, operation: Callable[[_Input], _Result], value: _Input) -> _Result:
        gate = self._gate
        if gate.is_owner():
            return operation(value)
        ready = gate.request(sync=True)
        try:
            ready.result()
            result = gate.run(ready, operation, value, sync=True)
            if result is None:
                raise RuntimeError("Synchronous backend admission was lost.")
            return result[0]
        finally:
            gate.withdraw(ready)

    async def _acall(self, operation: Callable[[_Input], _Result], value: _Input) -> _Result:
        gate = self._gate
        while True:
            ready = gate.request(sync=False)
            try:
                # Await admission before submitting a worker, never wait on
                # another operation inside that executor.
                await wrap_future(ready)
                result = await to_thread(gate.run, ready, operation, value, sync=False)
                if result is not None:
                    return result[0]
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


class _ThreadedBatchBackend(_ThreadedBackend):
    def __init__(self, backend: BatchCryptoBackend) -> None:
        super().__init__(backend)
        self._batch_backend = backend

    def encrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
        return self._call(partial(snapshot_batch, self._batch_backend.encrypt_many), plaintexts)

    def decrypt_many(self, ciphertexts: Sequence[bytes]) -> list[bytes]:
        return self._call(partial(snapshot_batch, self._batch_backend.decrypt_many), ciphertexts)

    async def aencrypt_many(self, plaintexts: Sequence[bytes]) -> list[bytes]:
        return await self._acall(
            partial(snapshot_batch, self._batch_backend.encrypt_many), plaintexts
        )

    async def adecrypt_many(self, ciphertexts: Sequence[bytes]) -> list[bytes]:
        return await self._acall(
            partial(snapshot_batch, self._batch_backend.decrypt_many), ciphertexts
        )


_threaded_backends: WeakSet[_ThreadedBackend] = WeakSet()


def _after_fork() -> None:
    # A worker holding this lock no longer exists in the child. Only replace
    # our adapter locks; the underlying backend owns its resources' lifecycle.
    for backend in _threaded_backends:
        backend._gate = SyncGate()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork)


class BackendRegistry:
    """Route bytes to a snapshot of trusted backend aliases.

    Supply named backends and a configured default. Select an alias explicitly or
    omit it to use the default. The registry does not infer a
    backend from ciphertext, retry with another backend, or manage keys.

    Each sync-only backend instance, including its aliases, is serialized within
    this registry. Sync callers can take priority before an async worker starts.
    Such backends must support worker threads. Share the registry
    rather than calling a non-thread-safe backend separately. A queued offloaded
    call can be canceled before dispatch. After dispatch, cancellation stops waiting
    but does not stop the operation or release the backend to another call.

    Batch methods return ordered lists or raise without partial results. Failed
    or canceled calls may already have performed provider operations.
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
        if force_nist_pqc_guidance():
            check_strict_routes(copied.values())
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
                if _has_async(backend):
                    adapters[identity] = backend
                elif _has_sync_batch(backend):
                    adapters[identity] = _ThreadedBatchBackend(backend)
                else:
                    adapters[identity] = _ThreadedBackend(backend)
            routes[name] = adapters[identity]
        self._backends = MappingProxyType(routes)

    @staticmethod
    def _valid_name(name: object) -> bool:
        return isinstance(name, str) and _NAME.fullmatch(name) is not None

    def _check_strict_routes(self) -> None:
        # All permitted built-ins natively support async; a threaded adapter here
        # represents an application extension, not an additional permitted type.
        check_strict_routes(self._backends.values())

    def _resolve(self, backend: str | None) -> AsyncCryptoBackend:
        if force_nist_pqc_guidance():
            self._check_strict_routes()
        name = self._default if backend is None else backend
        if not self._valid_name(name) or name not in self._backends:
            raise ConfigurationError("The requested backend is not configured.")
        return self._backends[name]

    def _has_native_sync_batch(self, alias: str) -> bool:
        # Capability inspection of an alias already validated by its trusted
        # envelope binding. Actual operations still resolve and enforce policy.
        return _has_sync_batch(self._backends[alias])

    def _native_sync_provider(self, alias: str) -> BatchCryptoBackend | None:
        # Use the actual registered provider/adapter identity, not user-facing
        # names or equal configuration. Separate sync adapters have separate gates.
        provider = self._backends[alias]
        return provider if _has_sync_batch(provider) else None

    def encrypt(self, plaintext: bytes, *, backend: str | None = None) -> bytes:
        """Encrypt bytes with the specified backend alias; never retry with another backend."""
        if not is_bytes(plaintext):
            raise TypeError("Plaintext must be bytes.")
        return _scalar_result(self._resolve(backend).encrypt(plaintext))

    def decrypt(self, ciphertext: bytes, *, backend: str | None = None) -> bytes:
        """Decrypt authenticated ciphertext with the specified backend alias only."""
        if not is_bytes(ciphertext):
            raise TypeError("Ciphertext must be bytes.")
        return _scalar_result(self._resolve(backend).decrypt(ciphertext))

    async def aencrypt(self, plaintext: bytes, *, backend: str | None = None) -> bytes:
        """Encrypt with a native async method or offload a sync-only backend."""
        if not is_bytes(plaintext):
            raise TypeError("Plaintext must be bytes.")
        return _scalar_result(await self._resolve(backend).aencrypt(plaintext))

    async def adecrypt(self, ciphertext: bytes, *, backend: str | None = None) -> bytes:
        """Decrypt using the same backend selection and error contract as decrypt()."""
        if not is_bytes(ciphertext):
            raise TypeError("Ciphertext must be bytes.")
        return _scalar_result(await self._resolve(backend).adecrypt(ciphertext))

    def encrypt_many(
        self, plaintexts: Sequence[bytes], *, backend: str | None = None
    ) -> list[bytes]:
        """Encrypt a byte sequence in order, or raise without returning partial results."""
        inputs = batch_values(plaintexts)
        current = self._resolve(backend)
        if not inputs:
            return []
        native = current.encrypt_many if _has_sync_batch(current) else None
        return sync_batch(inputs, current.encrypt, native)

    def decrypt_many(
        self, ciphertexts: Sequence[bytes], *, backend: str | None = None
    ) -> list[bytes]:
        """Decrypt a byte sequence in order, or raise without returning partial results."""
        inputs = batch_values(ciphertexts)
        current = self._resolve(backend)
        if not inputs:
            return []
        native = current.decrypt_many if _has_sync_batch(current) else None
        return sync_batch(inputs, current.decrypt, native)

    async def aencrypt_many(
        self, plaintexts: Sequence[bytes], *, backend: str | None = None
    ) -> list[bytes]:
        """Encrypt a byte sequence in order, using async or offloaded sync operations."""
        inputs = await async_batch_values(plaintexts)
        current = self._resolve(backend)
        if not inputs:
            return []
        native = current.aencrypt_many if _has_async_batch(current) else None
        return await async_batch(inputs, current.aencrypt, native)

    async def adecrypt_many(
        self, ciphertexts: Sequence[bytes], *, backend: str | None = None
    ) -> list[bytes]:
        """Decrypt a byte sequence in order, using async or offloaded sync operations."""
        inputs = await async_batch_values(ciphertexts)
        current = self._resolve(backend)
        if not inputs:
            return []
        native = current.adecrypt_many if _has_async_batch(current) else None
        return await async_batch(inputs, current.adecrypt, native)
