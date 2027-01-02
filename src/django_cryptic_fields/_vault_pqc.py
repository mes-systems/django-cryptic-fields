"""Verify strict Transit metadata for the current operation; never infer key versions from HTTP 404."""

from __future__ import annotations

import json
import re
from typing import NoReturn

from ._vault_response import successful_section, unique_pairs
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
    def reject_constant(_: str) -> NoReturn:
        raise ValueError

    if not raw or len(raw) > METADATA_LIMIT:
        _deny()
    try:
        envelope = json.loads(raw, object_pairs_hook=unique_pairs, parse_constant=reject_constant)
        data = successful_section(envelope, "data")
        if data is not None:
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
    """Return the approved latest native key version using latest_version_type, not the top-level type."""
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


def approve_rewrap_policy(data: dict[str, object], key: str, source: int, target: int) -> None:
    available = data.get("min_available_version")
    decrypt = data.get("min_decryption_version")
    encrypt = data.get("min_encryption_version")
    entries = data.get("keys")
    if (
        approved_latest(data, key) != target
        or data.get("type") != _TYPE
        or data.get("supports_encryption") is not True
        or data.get("supports_decryption") is not True
        or type(available) is not int
        or not 0 <= available <= source
        or type(decrypt) is not int
        or not 0 <= decrypt <= source
        or type(encrypt) is not int
        or not 0 <= encrypt <= target
        or not isinstance(entries, dict)
        or type(entries.get(str(source))) is not int
    ):
        _deny()


def approve_version(data: object, key: str, version: int) -> None:
    """Approve the exact native version from authoritative type evidence, not capabilities or timestamps."""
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
