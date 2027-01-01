"""Fernet compatibility using the maintained cryptography implementation."""

from asyncio import to_thread
from base64 import b64decode, urlsafe_b64encode
from binascii import Error as Base64Error

from cryptography.fernet import Fernet, InvalidToken

from .errors import ConfigurationError, InvalidCiphertextError


def _canonical_urlsafe_base64(value: bytes) -> bool:
    # Validate only transport encoding; authentication remains Fernet's job.
    try:
        return urlsafe_b64encode(b64decode(value, altchars=b"-_", validate=True)) == value
    except Base64Error:
        return False


class FernetBackend:
    """A single explicit key and standard Fernet ciphertext (no project envelope)."""

    __slots__ = ("_fernet",)

    def __init__(self, key: bytes | str) -> None:
        try:
            if isinstance(key, str):
                encoded = key.encode("ascii")
            elif isinstance(key, bytes):
                encoded = key
            else:
                raise TypeError
            if len(encoded) != 44 or not _canonical_urlsafe_base64(encoded):
                raise ValueError
            self._fernet = Fernet(encoded)
        except (ValueError, TypeError):
            raise ConfigurationError("Invalid Fernet key configuration.") from None

    def encrypt(self, plaintext: bytes) -> bytes:
        """Return the standard authenticated Fernet token for these bytes."""
        if not isinstance(plaintext, bytes):
            raise TypeError("Plaintext must be bytes.")
        return self._fernet.encrypt(plaintext)

    def decrypt(self, ciphertext: bytes) -> bytes:
        """Reject invalid tokens without returning plaintext, empty values, or fallbacks."""
        if not isinstance(ciphertext, bytes):
            raise TypeError("Ciphertext must be bytes.")
        if not _canonical_urlsafe_base64(ciphertext):
            raise InvalidCiphertextError("Invalid Fernet ciphertext.")
        try:
            return self._fernet.decrypt(ciphertext)
        except InvalidToken:
            raise InvalidCiphertextError("Invalid Fernet ciphertext.") from None

    async def aencrypt(self, plaintext: bytes) -> bytes:
        """Run the thread-safe Fernet operation off the event loop."""
        return await to_thread(self.encrypt, plaintext)

    async def adecrypt(self, ciphertext: bytes) -> bytes:
        return await to_thread(self.decrypt, ciphertext)
