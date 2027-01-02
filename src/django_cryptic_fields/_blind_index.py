"""Build bounded, versioned HMAC prefixes for opt-in encrypted text equality matching."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from hmac import compare_digest, new
from types import MappingProxyType
from typing import Literal, TypeAlias, TypeGuard

from .errors import ConfigurationError, InvalidCiphertextError

BlindIndexNormalization: TypeAlias = Literal["exact", "ascii-ci"]

_MAGIC = b"DCF-bi\x01"
_DOMAIN = b"DCF-blind-hmac\x01"
_PREFIX_BYTES = len(_MAGIC) + 1 + 4 + 32
_MAX_KEYS = 8
_INVALID_STORAGE = "Invalid DCF blind-indexed field ciphertext."
_INVALID_KEYS = "Invalid DCF blind index keyring configuration."


def _version(value: object) -> TypeGuard[int]:
    return type(value) is int and 1 <= value <= 0xFFFFFFFF


def _is_normalization(value: object) -> TypeGuard[BlindIndexNormalization]:
    return type(value) is str and value in ("exact", "ascii-ci")


def _normalization_tag(mode: BlindIndexNormalization) -> bytes:
    return b"\x00" if mode == "exact" else b"\x01"


def _normalize(value: bytes, mode: BlindIndexNormalization) -> bytes:
    # UTF-8 bytes.lower() changes only ASCII A–Z, not non-ASCII UTF-8.
    return value if mode == "exact" else value.lower()


def _copy_keys(keys: Mapping[int, bytes]) -> dict[int, bytes] | None:
    copied: dict[int, bytes] = {}
    try:
        for version, key in keys.items():
            if (
                len(copied) == _MAX_KEYS
                or not _version(version)
                or version in copied
                or type(key) is not bytes
                or len(key) != 32
                or any(compare_digest(key, previous) for previous in copied.values())
            ):
                return None
            copied[version] = key
    except Exception:  # noqa: BLE001 - custom key sources may include secrets in errors
        return None
    return copied


@dataclass(frozen=True, slots=True, eq=False, repr=False, init=False)
class BlindIndexKeyring:
    """Select one active blind-index write version and a bounded set of read versions.

    Use exact or ASCII-only case-insensitive normalization as configured by the
    field. Provision independent random 32-byte secrets. Never reuse encryption
    keys, Django SECRET_KEY, fallback material, or version numbers for blind indexes.
    """

    active_version: int
    _keys: Mapping[int, bytes]

    def __init__(self, *, active_version: int, keys: Mapping[int, bytes]) -> None:
        if not _version(active_version) or not isinstance(keys, Mapping):
            raise ConfigurationError(_INVALID_KEYS)
        copied = _copy_keys(keys)
        if copied is None or active_version not in copied:
            raise ConfigurationError(_INVALID_KEYS)
        object.__setattr__(self, "active_version", active_version)
        object.__setattr__(self, "_keys", MappingProxyType(copied))

    def _prefix(
        self, version: int, scope: bytes, mode: BlindIndexNormalization, normalized: bytes
    ) -> bytes:
        header = _normalization_tag(mode) + version.to_bytes(4, "big")
        mac = new(self._keys[version], _DOMAIN + scope + header, "sha256")
        mac.update(normalized)
        return _MAGIC + header + mac.digest()

    def _current(self, scope: bytes, mode: BlindIndexNormalization, normalized: bytes) -> bytes:
        return self._prefix(self.active_version, scope, mode, normalized)

    def _candidates(
        self, scope: bytes, mode: BlindIndexNormalization, normalized: bytes
    ) -> tuple[bytes, ...]:
        return tuple(self._prefix(version, scope, mode, normalized) for version in self._keys)


def _index_scope(policy: str, purpose: str) -> bytes:
    # DCF field construction already validates both ASCII identifiers.
    return (
        bytes((len(policy),))
        + policy.encode("ascii")
        + bytes((len(purpose),))
        + purpose.encode("ascii")
    )


def _split_indexed(value: bytes, mode: BlindIndexNormalization) -> tuple[bytes, bytes]:
    header = _MAGIC + _normalization_tag(mode)
    if (
        len(value) <= _PREFIX_BYTES
        or not value.startswith(header)
        or value[len(header) : len(header) + 4] == b"\0" * 4
    ):
        raise InvalidCiphertextError(_INVALID_STORAGE)
    return value[:_PREFIX_BYTES], value[_PREFIX_BYTES:]
