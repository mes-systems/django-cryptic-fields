"""Local AES-256-GCM ciphertext without a key identifier or application-domain binding."""

from asyncio import to_thread
from os import urandom

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ._bytes import base_bytes, is_bytes
from ._pqc_policy import check_direct_backend
from .errors import ConfigurationError, InvalidCiphertextError

_NONCE_BYTES = 12
_TAG_BYTES = 16
# Part of the wire contract; neither supplied by the caller nor stored in the token.
_AAD = b"django-cryptic-fields:raw:v1:aes-256-gcm"


class AESGCMBackend:
    """Encrypt with one dedicated, randomly generated 32-byte key.

    Tokens contain a fresh, random 96-bit nonce followed by ciphertext and its
    authentication tag. Nonce uniqueness is probabilistic. Across all writers,
    rotate before 2**32 encryptions with
    this key (NIST SP 800-38D, section 8.3), including discarded results after
    dispatch. The application must enforce this budget; the backend neither counts
    uses nor manages keys. A token is not bound to a particular row, field, or tenant.
    """

    __slots__ = ("_cipher",)

    def __init__(self, key: bytes) -> None:
        check_direct_backend(self, AESGCMBackend)
        if type(key) is not bytes or len(key) != 32:
            raise ConfigurationError("Invalid AES-256-GCM key configuration.")
        self._cipher = AESGCM(key)

    def encrypt(self, plaintext: bytes) -> bytes:
        check_direct_backend(self, AESGCMBackend)
        if not is_bytes(plaintext):
            raise TypeError("Plaintext must be bytes.")
        nonce = urandom(_NONCE_BYTES)
        return nonce + self._cipher.encrypt(nonce, base_bytes(plaintext), _AAD)

    @staticmethod
    def _envelope_ciphertext_bound(plaintext_size: int) -> int:
        return _NONCE_BYTES + plaintext_size + _TAG_BYTES

    @staticmethod
    def _preflight_envelope_ciphertext(ciphertext: bytes) -> None:
        if not is_bytes(ciphertext):
            raise TypeError("Ciphertext must be bytes.")
        if bytes.__len__(ciphertext) < _NONCE_BYTES + _TAG_BYTES:
            raise InvalidCiphertextError("Invalid AES-256-GCM ciphertext.")

    def decrypt(self, ciphertext: bytes) -> bytes:
        check_direct_backend(self, AESGCMBackend)
        self._preflight_envelope_ciphertext(ciphertext)
        ciphertext = base_bytes(ciphertext)
        try:
            return self._cipher.decrypt(ciphertext[:_NONCE_BYTES], ciphertext[_NONCE_BYTES:], _AAD)
        except InvalidTag:
            pass
        raise InvalidCiphertextError("Invalid AES-256-GCM ciphertext.")

    async def aencrypt(self, plaintext: bytes) -> bytes:
        """Offload encryption to a worker thread; cancellation cannot undo dispatched encryption."""
        check_direct_backend(self, AESGCMBackend)
        return await to_thread(self.encrypt, plaintext)

    async def adecrypt(self, ciphertext: bytes) -> bytes:
        """Offload authenticated decryption to a worker thread."""
        check_direct_backend(self, AESGCMBackend)
        return await to_thread(self.decrypt, ciphertext)
