"""Strict, operation-scoped Transit metadata checks. Never infer a version from a 404."""

from __future__ import annotations

import json
import re
from typing import NoReturn

from .errors import BackendUnavailableError, BatchFailureReason, BatchOperationError

METADATA_LIMIT = 1024 * 1024
_MAX_VERSION = 2**31 - 1
_TOKEN = re.compile(rb"vault:v([1-9][0-9]{0,9}):")
_TOKEN_TEXT = re.compile(r"vault:v([1-9][0-9]{0,9}):")
_TYPE = "aes256-gcm96"


def _deny() -> NoReturn:
    raise BackendUnavailableError("The Transit key version could not be approved.")


def _version(value: object) -> int:
    if type(value) is not int or not 1 <= value <= _MAX_VERSION:
        _deny()
    return value


def metadata_data(raw: bytes) -> dict[str, object]:
    from ._vault_batch import _unique_pairs

    def reject_constant(_: str) -> NoReturn:
        raise ValueError

    if not raw or len(raw) > METADATA_LIMIT:
        _deny()
    try:
        envelope = json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=reject_constant)
        if isinstance(envelope, dict) and envelope.get("errors", []) == []:
            data = envelope.get("data")
            if isinstance(data, dict):
                return data
    except (ValueError, RecursionError):
        pass
    _deny()


def _has_convergent_or_kdf(data: dict) -> bool:
    # v2.2.3 omits convergent_encryption entirely when derived=false.
    return data.get("convergent_encryption", False) is not False or any(
        field in data for field in ("convergent_encryption_version", "kdf", "kdf_mode")
    )


def approved_latest(data: object, key: str) -> int:
    """Return a version to pin; the policy's original 'type' is NOT its latest type."""
    if (
        not isinstance(data, dict)
        or data.get("name") != key
        or not isinstance(data.get("type"), str)
        or not data["type"]
        or data.get("latest_version_type") != _TYPE
        or data.get("derived") is not False
        or _has_convergent_or_kdf(data)
    ):
        _deny()
    latest = _version(data.get("latest_version"))
    entries = data.get("keys")
    # For symmetric versions Vault emits a UNIX timestamp, not a key type.
    if not isinstance(entries, dict) or type(entries.get(str(latest))) is not int:
        _deny()
    return latest


def approve_version(data: object, key: str, version: int) -> None:
    """Require the requested version, never trust cumulative capabilities or timestamps."""
    _version(version)
    if (
        not isinstance(data, dict)
        or data.get("name") != key
        or _version(data.get("version")) != version
        or data.get("type") != _TYPE
        or data.get("derived", False) is not False
        or _has_convergent_or_kdf(data)
    ):
        _deny()


def ciphertext_version(validated_token: str | bytes) -> int:
    # The caller validates the whole native token with the ordinary wire codec.
    # Limit the numeric field *before* int conversion, even on Python 3.10.
    match = (
        _TOKEN.match(validated_token)
        if isinstance(validated_token, bytes)
        else _TOKEN_TEXT.match(validated_token)
    )
    if match is None or match.end() == len(validated_token):
        _deny()
    return _version(int(match[1]))


def versions_for_decrypt(values: tuple[bytes, ...]) -> frozenset[int]:
    versions: set[int] = set()
    for index, value in enumerate(values):
        try:
            versions.add(ciphertext_version(value))
            continue
        except BackendUnavailableError:
            pass
        raise BatchOperationError((index,), reason=BatchFailureReason.INVALID_CIPHERTEXT)
    return frozenset(versions)


def historical_versions(versions: frozenset[int], latest: int) -> tuple[int, ...]:
    _version(latest)
    if any(_version(v) > latest for v in versions):
        _deny()
    return tuple(sorted(versions - {latest}))


def require_ciphertext_version(
    validated_token: str | bytes, expected: int, reported: object
) -> None:
    if _version(reported) != _version(expected) or ciphertext_version(validated_token) != expected:
        _deny()
