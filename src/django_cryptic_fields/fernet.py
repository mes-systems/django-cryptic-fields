"""Fernet compatibility using the maintained cryptography implementation."""

from asyncio import to_thread
from base64 import b64decode, urlsafe_b64encode
from binascii import Error as Base64Error

from cryptography.fernet import Fernet, InvalidToken

from ._pqc_policy import InsecureFallbacks, check_direct_backend
from .errors import ConfigurationError, InvalidCiphertextError

# Standard Fernet wire format: version, timestamp, IV, padded blocks, HMAC.
_BLOCK_BYTES = 16
_FIXED_BYTES = 1 + 8 + _BLOCK_BYTES + 32


def _decode_canonical(value: bytes) -> bytes | None:
    # Validate only transport encoding; authentication remains Fernet's job.
    try:
        decoded = b64decode(value, altchars=b"-_", validate=True)
    except Base64Error:
        return None
    return decoded if urlsafe_b64encode(decoded) == value else None


class FernetBackend:
    """A single explicit key and standard Fernet ciphertext (no project envelope)."""

    __slots__ = ("_fernet",)

    def __init__(self, key: bytes | str) -> None:
        check_direct_backend(self, FernetBackend, InsecureFallbacks.FERNET)
        try:
            if isinstance(key, str):
                encoded = key.encode("ascii")
            elif isinstance(key, bytes):
                encoded = key
            else:
                raise TypeError
            if len(encoded) != 44 or _decode_canonical(encoded) is None:
                raise ValueError
            self._fernet = Fernet(encoded)
        except (ValueError, TypeError):
            raise ConfigurationError("Invalid Fernet key configuration.") from None

    def encrypt(self, plaintext: bytes) -> bytes:
        """Return the standard authenticated Fernet token for these bytes."""
        check_direct_backend(self, FernetBackend, InsecureFallbacks.FERNET)
        if not isinstance(plaintext, bytes):
            raise TypeError("Plaintext must be bytes.")
        return self._fernet.encrypt(plaintext)

    @staticmethod
    def _envelope_ciphertext_bound(plaintext_size: int) -> int:
        padded = (plaintext_size // _BLOCK_BYTES + 1) * _BLOCK_BYTES
        return 4 * ((_FIXED_BYTES + padded + 2) // 3)

    @staticmethod
    def _preflight_envelope_ciphertext(ciphertext: bytes) -> None:
        if not isinstance(ciphertext, bytes):
            raise TypeError("Ciphertext must be bytes.")
        raw = _decode_canonical(ciphertext)
        if (
            raw is None
            or not raw.startswith(b"\x80")
            or len(raw) < _FIXED_BYTES + _BLOCK_BYTES
            or (len(raw) - _FIXED_BYTES) % _BLOCK_BYTES
        ):
            raise InvalidCiphertextError("Invalid Fernet ciphertext.")

    def decrypt(self, ciphertext: bytes) -> bytes:
        """Reject invalid tokens without returning plaintext, empty values, or fallbacks."""
        check_direct_backend(self, FernetBackend, InsecureFallbacks.FERNET)
        self._preflight_envelope_ciphertext(ciphertext)
        try:
            return self._fernet.decrypt(ciphertext)
        except InvalidToken:
            raise InvalidCiphertextError("Invalid Fernet ciphertext.") from None

    async def aencrypt(self, plaintext: bytes) -> bytes:
        """Run the thread-safe Fernet operation off the event loop."""
        check_direct_backend(self, FernetBackend, InsecureFallbacks.FERNET)
        return await to_thread(self.encrypt, plaintext)

    async def adecrypt(self, ciphertext: bytes) -> bytes:
        check_direct_backend(self, FernetBackend, InsecureFallbacks.FERNET)
        return await to_thread(self.decrypt, ciphertext)
