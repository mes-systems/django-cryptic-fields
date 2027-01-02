"""Encode and parse DCF v1 frames without authenticating ciphertext or dispatching a backend."""

import re
from dataclasses import dataclass
from enum import Enum

from .errors import ConfigurationError, InvalidCiphertextError


class EnvelopeSuite(Enum):
    """Stable identifiers for supported DCF v1 native ciphertext formats."""

    FERNET = 1
    AES_256_GCM = 2
    # Value 3 remains reserved for IETF ChaCha20-Poly1305 (96-bit nonce).
    VAULT_TRANSIT = 4
    XCHACHA20_POLY1305 = 5
    RSA_OAEP_256_AES_256_GCM = 6
    MLKEM1024_HPKE_AES_256_GCM = 7


_OUTER = b"DCF\x01"
_INNER = b"DCF-inner\x01"
_FIXED_HEADER_BYTES = 10
_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,62}")
_SUITES = {suite.value: suite for suite in EnvelopeSuite}
_INVALID = "Invalid DCF envelope."


def _identifier(value: str) -> bool:
    return type(value) is str and 1 <= len(value) <= 63 and _IDENTIFIER.fullmatch(value) is not None


@dataclass(frozen=True, slots=True)
class RouteIdentity:
    """Identify one logical suite, key ID, and positive key version.

    A route parsed from an outer header is an unverified claim, not trusted
    configuration or an authenticated key identifier.
    """

    suite: EnvelopeSuite
    key_id: str
    version: int

    def __post_init__(self) -> None:
        if (
            type(self.suite) is not EnvelopeSuite
            or not _identifier(self.key_id)
            or type(self.version) is not int
            or not 1 <= self.version <= 0xFFFFFFFF
        ):
            raise ConfigurationError("Invalid DCF route configuration.")


def _check_limit(limit: int) -> None:
    if type(limit) is not int or limit < 0:
        raise ConfigurationError("Invalid DCF byte limit.")


def encode_header(route: RouteIdentity) -> bytes:
    """Encode the one canonical representation of a validated route."""
    if type(route) is not RouteIdentity:
        raise ConfigurationError("Invalid DCF route configuration.")
    key = route.key_id.encode("ascii")
    return (
        _OUTER
        + bytes((route.suite.value,))
        + route.version.to_bytes(4, "big")
        + bytes((len(key),))
        + key
    )


def split_envelope(token: bytes, *, max_token_bytes: int) -> tuple[RouteIdentity, bytes]:
    """Split a bounded token into an unverified route and opaque native ciphertext.

    Select a reader only from trusted configuration. This function performs no
    integrity or policy-domain check. The byte limit includes the header.
    """
    _check_limit(max_token_bytes)
    if type(token) is not bytes:
        raise TypeError("Ciphertext must be bytes.")
    if not _FIXED_HEADER_BYTES < len(token) <= max_token_bytes or not token.startswith(_OUTER):
        raise InvalidCiphertextError(_INVALID)
    suite = _SUITES.get(token[4])
    version = int.from_bytes(token[5:9], "big")
    key_size = token[9]
    end = _FIXED_HEADER_BYTES + key_size
    if suite is None or version == 0 or not 1 <= key_size <= 63 or end >= len(token):
        raise InvalidCiphertextError(_INVALID)
    key = token[_FIXED_HEADER_BYTES:end]
    if not key.isascii():
        raise InvalidCiphertextError(_INVALID)
    key_id = key.decode("ascii")
    if not _identifier(key_id):
        raise InvalidCiphertextError(_INVALID)
    return RouteIdentity(suite, key_id, version), token[end:]


def _prefix(route: RouteIdentity, policy_id: str, purpose: str) -> bytes:
    if not _identifier(policy_id) or not _identifier(purpose):
        raise ConfigurationError("Invalid DCF policy or purpose.")
    return b"".join(
        (
            _INNER,
            bytes((len(policy_id),)),
            policy_id.encode("ascii"),
            bytes((len(purpose),)),
            purpose.encode("ascii"),
            encode_header(route),
        )
    )


def encode_inner(
    plaintext: bytes,
    route: RouteIdentity,
    *,
    policy_id: str,
    purpose: str,
    max_plaintext_bytes: int,
) -> bytes:
    """Build the inner route, policy, purpose, and payload frame for native authenticated encryption."""
    _check_limit(max_plaintext_bytes)
    if type(plaintext) is not bytes:
        raise TypeError("Plaintext must be bytes.")
    if len(plaintext) > max_plaintext_bytes:
        raise ValueError("Plaintext exceeds DCF byte limit.")
    return _prefix(route, policy_id, purpose) + plaintext


def _authenticated_payload_offset(
    authenticated_frame: bytes,
    route: RouteIdentity,
    *,
    policy_id: str,
    purpose: str,
    max_plaintext_bytes: int,
) -> int:
    """Validate the already authenticated frame without copying its payload."""
    _check_limit(max_plaintext_bytes)
    if type(authenticated_frame) is not bytes:
        raise TypeError("Authenticated frame must be bytes.")
    prefix = _prefix(route, policy_id, purpose)
    size = len(authenticated_frame) - len(prefix)
    if not 0 <= size <= max_plaintext_bytes or not authenticated_frame.startswith(prefix):
        raise InvalidCiphertextError(_INVALID)
    return len(prefix)
