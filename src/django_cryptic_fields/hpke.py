"""Local HPKE Base mode: ML-KEM-1024, HKDF-SHA512, and AES-256-GCM.

The native token is the encapsulated key followed by ciphertext (enc || ct). ML-KEM is standardized by FIPS 203;
this HPKE post-quantum extension uses draft-ietf-hpke-pq-05, not a final RFC or
FIPS certification. An incompatible wire change requires a distinct version
and suite. Anyone with the recipient's public key can create a valid message;
Base mode does not authenticate the sender.
"""

from asyncio import to_thread
from functools import cache
from typing import NamedTuple

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite

from ._bytes import base_bytes, is_bytes
from ._pqc_policy import check_direct_backend
from .errors import BackendUnavailableError, ConfigurationError, InvalidCiphertextError

_INFO = b"django-cryptic-fields:raw:v1:mlkem1024-hpke-hkdf-sha512-aes-256-gcm"
_OVERHEAD = 1568 + 16  # ML-KEM-1024 encapsulation + GCM tag, part of the wire contract.
_UNAVAILABLE = "The configured ML-KEM-1024 HPKE provider is unavailable."
_INVALID = "Invalid ML-KEM-1024 HPKE ciphertext."


class _Provider(NamedTuple):
    suite: Suite
    private_type: type[MLKEM1024PrivateKey]
    public_type: type[MLKEM1024PublicKey]


@cache
def _provider() -> _Provider:
    # The documented key classes are ABCs. Discover native types from the public
    # API without inspecting/exporting caller keys or importing private bindings.
    # This public probe seed is NEVER used for field data; cache only types/suite.
    try:
        witness = MLKEM1024PrivateKey.from_seed_bytes(bytes(64))
        suite = Suite(KEM.MLKEM1024, KDF.HKDF_SHA512, AEAD.AES_256_GCM)
        return _Provider(suite, type(witness), type(witness.public_key()))
    except UnsupportedAlgorithm:
        pass
    raise BackendUnavailableError(_UNAVAILABLE)


class MLKEM1024HPKEEncryptor:
    """Encrypt with a separately provisioned ML-KEM-1024 public key; cannot decrypt."""

    __slots__ = ("_public_key",)

    def __init__(self, public_key: MLKEM1024PublicKey) -> None:
        check_direct_backend(self, MLKEM1024HPKEEncryptor)
        if type(public_key) is not _provider().public_type:
            raise ConfigurationError("Invalid ML-KEM-1024 HPKE public key configuration.")
        self._public_key = public_key

    def encrypt(self, plaintext: bytes) -> bytes:
        check_direct_backend(self, MLKEM1024HPKEEncryptor)
        if not is_bytes(plaintext):
            raise TypeError("Plaintext must be bytes.")
        try:
            return _provider().suite.encrypt(base_bytes(plaintext), self._public_key, info=_INFO)
        except UnsupportedAlgorithm:
            pass
        raise BackendUnavailableError(_UNAVAILABLE)

    async def aencrypt(self, plaintext: bytes) -> bytes:
        check_direct_backend(self, MLKEM1024HPKEEncryptor)
        return await to_thread(self.encrypt, plaintext)


class MLKEM1024HPKEBackend:
    """Encrypt and decrypt using a native ML-KEM-1024 private key and its derived public key."""

    __slots__ = ("_private_key", "_writer")

    def __init__(self, private_key: MLKEM1024PrivateKey) -> None:
        check_direct_backend(self, MLKEM1024HPKEBackend)
        if type(private_key) is not _provider().private_type:
            raise ConfigurationError("Invalid ML-KEM-1024 HPKE private key configuration.")
        self._private_key = private_key
        self._writer = MLKEM1024HPKEEncryptor(private_key.public_key())

    def encrypt(self, plaintext: bytes) -> bytes:
        check_direct_backend(self, MLKEM1024HPKEBackend)
        return self._writer.encrypt(plaintext)

    async def aencrypt(self, plaintext: bytes) -> bytes:
        check_direct_backend(self, MLKEM1024HPKEBackend)
        return await to_thread(self.encrypt, plaintext)

    @staticmethod
    def _envelope_ciphertext_bound(plaintext_size: int) -> int:
        return plaintext_size + _OVERHEAD

    @staticmethod
    def _preflight_envelope_ciphertext(ciphertext: bytes) -> None:
        if not is_bytes(ciphertext):
            raise TypeError("Ciphertext must be bytes.")
        if bytes.__len__(ciphertext) < _OVERHEAD:
            raise InvalidCiphertextError(_INVALID)

    def decrypt(self, ciphertext: bytes) -> bytes:
        check_direct_backend(self, MLKEM1024HPKEBackend)
        self._preflight_envelope_ciphertext(ciphertext)
        try:
            return _provider().suite.decrypt(base_bytes(ciphertext), self._private_key, info=_INFO)
        except InvalidTag:
            error = InvalidCiphertextError(_INVALID)
        except UnsupportedAlgorithm:
            error = BackendUnavailableError(_UNAVAILABLE)
        raise error

    async def adecrypt(self, ciphertext: bytes) -> bytes:
        check_direct_backend(self, MLKEM1024HPKEBackend)
        return await to_thread(self.decrypt, ciphertext)
