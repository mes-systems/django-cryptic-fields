"""Local XChaCha20-Poly1305 through the optional PyNaCl/libsodium provider."""

from asyncio import to_thread
from os import urandom

from ._bytes import base_bytes, is_bytes
from ._pqc_policy import InsecureFallbacks, check_direct_backend
from .errors import BackendUnavailableError, ConfigurationError, InvalidCiphertextError

_NONCE_BYTES = 24
_TAG_BYTES = 16
_AAD = b"django-cryptic-fields:raw:v1:xchacha20-poly1305"


class XChaCha20Poly1305Backend:
    """Encrypt with one dedicated 32-byte key.

    Each token contains a fresh 192-bit OS-random nonce followed by ciphertext and
    the full authentication tag. All writers, including restored or cloned virtual
    machines, must have independent OS randomness. No counters, fallback algorithm,
    key discovery, or per-row binding is provided.
    """

    __slots__ = ("_bindings", "_crypto_error", "_key")

    def __init__(self, key: bytes) -> None:
        check_direct_backend(self, XChaCha20Poly1305Backend, InsecureFallbacks.XCHACHA20_POLY1305)
        if type(key) is not bytes or len(key) != 32:
            raise ConfigurationError("Invalid XChaCha20-Poly1305 key configuration.")
        try:
            from nacl import exceptions
        except (ImportError, OSError):
            pass
        else:
            try:
                # The bindings import initializes sodium; a native refusal
                # is reported as nacl.exceptions.RuntimeError.
                from nacl import bindings
            except (ImportError, OSError, exceptions.RuntimeError):
                pass
            else:
                self._bindings = bindings
                self._crypto_error = exceptions.CryptoError
                self._key = key
                return
        raise ConfigurationError("XChaCha20-Poly1305 requires the working 'xchacha' extra.")

    def encrypt(self, plaintext: bytes) -> bytes:
        check_direct_backend(self, XChaCha20Poly1305Backend, InsecureFallbacks.XCHACHA20_POLY1305)
        if not is_bytes(plaintext):
            raise TypeError("Plaintext must be bytes.")
        plaintext = base_bytes(plaintext)
        try:
            nonce = urandom(_NONCE_BYTES)
            return nonce + self._bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
                plaintext, _AAD, nonce, self._key
            )
        except (OSError, self._crypto_error):
            pass
        raise BackendUnavailableError("XChaCha20-Poly1305 encryption unavailable.")

    @staticmethod
    def _envelope_ciphertext_bound(plaintext_size: int) -> int:
        return _NONCE_BYTES + plaintext_size + _TAG_BYTES

    @staticmethod
    def _preflight_envelope_ciphertext(ciphertext: bytes) -> None:
        if not is_bytes(ciphertext):
            raise TypeError("Ciphertext must be bytes.")
        if bytes.__len__(ciphertext) < _NONCE_BYTES + _TAG_BYTES:
            raise InvalidCiphertextError("Invalid XChaCha20-Poly1305 ciphertext.")

    def decrypt(self, ciphertext: bytes) -> bytes:
        check_direct_backend(self, XChaCha20Poly1305Backend, InsecureFallbacks.XCHACHA20_POLY1305)
        self._preflight_envelope_ciphertext(ciphertext)
        ciphertext = base_bytes(ciphertext)
        try:
            return self._bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
                ciphertext[_NONCE_BYTES:], _AAD, ciphertext[:_NONCE_BYTES], self._key
            )
        except self._crypto_error:
            pass
        raise InvalidCiphertextError("Invalid XChaCha20-Poly1305 ciphertext.")

    async def aencrypt(self, plaintext: bytes) -> bytes:
        """Offload encryption; cancellation does not undo a dispatched operation or make its nonce reusable."""
        check_direct_backend(self, XChaCha20Poly1305Backend, InsecureFallbacks.XCHACHA20_POLY1305)
        return await to_thread(self.encrypt, plaintext)

    async def adecrypt(self, ciphertext: bytes) -> bytes:
        check_direct_backend(self, XChaCha20Poly1305Backend, InsecureFallbacks.XCHACHA20_POLY1305)
        return await to_thread(self.decrypt, ciphertext)
