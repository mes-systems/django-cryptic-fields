"""Explicit routing of bytes to local or application-supplied backends."""

from collections.abc import Mapping
from re import compile
from types import MappingProxyType
from typing import Protocol

from .errors import ConfigurationError

_NAME = compile(r"[A-Za-z][A-Za-z0-9._-]{0,62}")


class CryptoBackend(Protocol):
    """A trusted byte-to-byte encryption implementation supplied by the application."""

    def encrypt(self, plaintext: bytes) -> bytes: ...

    def decrypt(self, ciphertext: bytes) -> bytes: ...


class BackendRegistry:
    """Snapshot of the application's explicit backend mapping.

    Choose the backend from trusted application configuration. This registry does not
    infer it from ciphertext, retry with a different backend, or manage key lifecycles.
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
        self._backends = MappingProxyType(copied)

    @staticmethod
    def _valid_name(name: object) -> bool:
        return isinstance(name, str) and _NAME.fullmatch(name) is not None

    def _resolve(self, backend: str | None) -> CryptoBackend:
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
