"""Fernet compatibility using the cryptography implementation; not a DCF envelope by itself."""

from asyncio import to_thread
from base64 import b64decode, urlsafe_b64encode
from binascii import Error as Base64Error
from typing import cast

from cryptography.fernet import Fernet, InvalidToken

from ._bytes import base_bytes, is_bytes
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
    """Encrypt and decrypt standard Fernet tokens with one explicit key."""

    __slots__ = ("_fernet",)

    def __init__(self, key: bytes | str) -> None:
        check_direct_backend(self, FernetBackend, InsecureFallbacks.FERNET)
        try:
            if issubclass(type(key), str) and str.__len__(cast(str, key)) == 44:
                encoded = str.encode(cast(str, key), "ascii")
            elif is_bytes(key) and bytes.__len__(key) == 44:
                encoded = base_bytes(key)
            else:
                raise TypeError
            if _decode_canonical(encoded) is None:
                raise ValueError
            self._fernet = Fernet(encoded)
            return
        except (ValueError, TypeError):
            pass
        raise ConfigurationError("Invalid Fernet key configuration.")

    def encrypt(self, plaintext: bytes) -> bytes:
        """Return the standard authenticated Fernet token for these bytes."""
        check_direct_backend(self, FernetBackend, InsecureFallbacks.FERNET)
        if not is_bytes(plaintext):
            raise TypeError("Plaintext must be bytes.")
        return self._fernet.encrypt(base_bytes(plaintext))

    @staticmethod
    def _envelope_ciphertext_bound(plaintext_size: int) -> int:
        padded = (plaintext_size // _BLOCK_BYTES + 1) * _BLOCK_BYTES
        return 4 * ((_FIXED_BYTES + padded + 2) // 3)

    @staticmethod
    def _preflight_envelope_ciphertext(ciphertext: bytes) -> None:
        if not is_bytes(ciphertext):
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
        """Return plaintext for a valid token or raise InvalidCiphertextError; never try a fallback."""
        check_direct_backend(self, FernetBackend, InsecureFallbacks.FERNET)
        if not is_bytes(ciphertext):
            raise TypeError("Ciphertext must be bytes.")
        ciphertext = base_bytes(ciphertext)
        self._preflight_envelope_ciphertext(ciphertext)
        try:
            return self._fernet.decrypt(ciphertext)
        except InvalidToken:
            pass
        raise InvalidCiphertextError("Invalid Fernet ciphertext.")

    async def aencrypt(self, plaintext: bytes) -> bytes:
        """Run the thread-safe Fernet operation off the event loop."""
        check_direct_backend(self, FernetBackend, InsecureFallbacks.FERNET)
        return await to_thread(self.encrypt, plaintext)

    async def adecrypt(self, ciphertext: bytes) -> bytes:
        check_direct_backend(self, FernetBackend, InsecureFallbacks.FERNET)
        return await to_thread(self.decrypt, ciphertext)
