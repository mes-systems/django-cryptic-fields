"""Local classical compatibility only: short RSAES-OAEP and one compact JWE profile.

Public-key encryption authenticates neither the sender nor the origin of a new
record. Anyone with the recipient's public key can create a valid ciphertext.
Use dedicated keys for each suite and a trusted write path. No Vault or JOSE
algorithm discovery; RSA is never admitted under DCF's strict PQC policy.
"""

import base64
import re
from abc import ABC, abstractmethod
from asyncio import to_thread
from dataclasses import dataclass
from os import urandom

from cryptography.exceptions import InternalError, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ._bytes import base_bytes, is_bytes
from ._pqc_policy import force_nist_pqc_guidance
from .errors import BackendUnavailableError, ConfigurationError, InvalidCiphertextError


def _b64(value: bytes) -> bytes:
    return base64.urlsafe_b64encode(value).rstrip(b"=")


# RFC 7516 §5.1 and §7.1: the transmitted encoded protected header is the AAD.
# This is a fixed profile, not a general-purpose JOSE parser.
_HEADER = _b64(b'{"alg":"RSA-OAEP-256","enc":"A256GCM","typ":"DCF-RSA-JWE-v1"}')
_RAW_LABEL = b"django-cryptic-fields:raw:v1:rsa-oaep-sha256"
_RAW_OAEP = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), _RAW_LABEL)
_JWE_OAEP = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
# Includes room for the DCF v1 inner header at the envelope's 16 MiB ceiling.
_MAX_FRAME = 17 * 1024 * 1024
_BASE64URL = re.compile(rb"[A-Za-z0-9_-]*")
_UNAVAILABLE = "Local RSA provider is unavailable."
_INVALID = "Invalid RSA ciphertext."
_PROVIDER_ERRORS = (InternalError, UnsupportedAlgorithm, OSError)


def _classical_only() -> None:
    if force_nist_pqc_guidance():
        raise ConfigurationError("Local RSA is not permitted by DCF_FORCE_NIST_PQC_GUIDANCE.")


def _require_bytes(value: bytes, *, encrypt: bool, maximum: int) -> bytes:
    if not is_bytes(value):
        raise TypeError("Plaintext must be bytes." if encrypt else "Ciphertext must be bytes.")
    if bytes.__len__(value) > maximum:
        if encrypt:
            raise ValueError("Plaintext exceeds RSA backend byte limit.")
        raise InvalidCiphertextError(_INVALID)
    return base_bytes(value)


def _encoded_size(size: int) -> int:
    return (4 * size + 2) // 3


def _canonical(value: bytes) -> bool:
    # RFC 4648 §3.5: unused trailing bits must be zero. No padding or whitespace.
    remainder = len(value) % 4
    return (
        remainder != 1
        and (remainder != 2 or value[-1] in b"AQgw")
        and (remainder != 3 or value[-1] in b"AEIMQUYcgkosw048")
        and _BASE64URL.fullmatch(value) is not None
    )


def _decode(value: bytes) -> bytes:
    # Only called after _canonical; add back the implicit RFC 7515 App C padding.
    return base64.urlsafe_b64decode(value + b"=" * (-len(value) % 4))


@dataclass(frozen=True, slots=True, init=False, repr=False, eq=False)
class _Writer(ABC):
    _public: rsa.RSAPublicKey
    _width: int

    def __init__(self, public_key: rsa.RSAPublicKey) -> None:
        _classical_only()
        if not issubclass(type(public_key), rsa.RSAPublicKey):
            raise ConfigurationError("Supply a local RSA public key.")
        bits = public_key.key_size
        if not 3072 <= bits <= 8192 or public_key.public_numbers().e != 65537:
            raise ConfigurationError("DCF requires a 3072–8192-bit RSA key with exponent 65537.")
        object.__setattr__(self, "_public", public_key)
        object.__setattr__(self, "_width", (bits + 7) // 8)

    @abstractmethod
    def encrypt(self, plaintext: bytes) -> bytes: ...

    async def aencrypt(self, plaintext: bytes) -> bytes:
        _classical_only()
        return await to_thread(self.encrypt, plaintext)


class _Reader(ABC):
    __slots__ = ()

    @abstractmethod
    def decrypt(self, ciphertext: bytes) -> bytes: ...

    async def adecrypt(self, ciphertext: bytes) -> bytes:
        _classical_only()
        return await to_thread(self.decrypt, ciphertext)


def _for_reading(key: rsa.RSAPrivateKey) -> rsa.RSAPublicKey:
    _classical_only()
    if not issubclass(type(key), rsa.RSAPrivateKey):
        raise ConfigurationError("Supply a local RSA private key.")
    return key.public_key()


class RSAOAEPEncryptor(_Writer):
    """Public-only short-message RSAES-OAEP with SHA256/MGF1-SHA256 and DCF label.

    The native plaintext limit is modulus bytes minus 66. Never splits a message
    into blocks or switches schemes. Not a general field-envelope suite.
    """

    __slots__ = ()

    def encrypt(self, plaintext: bytes) -> bytes:
        _classical_only()
        value = _require_bytes(plaintext, encrypt=True, maximum=self._width - 66)
        try:
            return self._public.encrypt(value, _RAW_OAEP)
        except (ValueError, *_PROVIDER_ERRORS):
            pass
        raise BackendUnavailableError(_UNAVAILABLE)


@dataclass(frozen=True, slots=True, init=False, repr=False, eq=False)
class RSAOAEPBackend(RSAOAEPEncryptor, _Reader):
    """Short-message RSA public writer and private reader, not sender authentication."""

    _private: rsa.RSAPrivateKey

    def __init__(self, private_key: rsa.RSAPrivateKey) -> None:
        RSAOAEPEncryptor.__init__(self, _for_reading(private_key))
        object.__setattr__(self, "_private", private_key)

    def decrypt(self, ciphertext: bytes) -> bytes:
        _classical_only()
        token = _require_bytes(ciphertext, encrypt=False, maximum=self._width)
        if len(token) != self._width:
            raise InvalidCiphertextError(_INVALID)
        try:
            return self._private.decrypt(token, _RAW_OAEP)
        except ValueError:
            error: Exception = InvalidCiphertextError(_INVALID)
        except _PROVIDER_ERRORS:
            error = BackendUnavailableError(_UNAVAILABLE)
        raise error


class RSAOAEP256AESGCMEncryptor(_Writer):
    """Public-only single-recipient compact JWE; a new CEK and IV for each value."""

    __slots__ = ()

    def _envelope_ciphertext_bound(self, plaintext_size: int) -> int:
        if not 0 <= plaintext_size <= _MAX_FRAME:
            raise ValueError("Plaintext exceeds RSA backend byte limit.")
        # Four dots, one RSA ciphertext, a 12-byte IV and a 16-byte GCM tag.
        return (
            len(_HEADER) + 4 + _encoded_size(self._width) + 16 + _encoded_size(plaintext_size) + 22
        )

    def encrypt(self, plaintext: bytes) -> bytes:
        _classical_only()
        value = _require_bytes(plaintext, encrypt=True, maximum=_MAX_FRAME)
        try:
            cek, iv = urandom(32), urandom(12)
            wrapped = self._public.encrypt(cek, _JWE_OAEP)
            sealed = AESGCM(cek).encrypt(iv, value, _HEADER)
        except (ValueError, *_PROVIDER_ERRORS):
            pass
        else:
            return b".".join(
                (_HEADER, _b64(wrapped), _b64(iv), _b64(sealed[:-16]), _b64(sealed[-16:]))
            )
        raise BackendUnavailableError(_UNAVAILABLE)

    def _parts(self, ciphertext: bytes) -> tuple[bytes, bytes, bytes, bytes]:
        token = _require_bytes(
            ciphertext, encrypt=False, maximum=self._envelope_ciphertext_bound(_MAX_FRAME)
        )
        parts = token.split(b".", 4)
        if len(parts) != 5:
            raise InvalidCiphertextError(_INVALID)
        header, wrapped, iv, body, tag = parts
        if (
            header != _HEADER
            or len(wrapped) != _encoded_size(self._width)
            or len(iv) != 16
            or len(tag) != 22
            or not all(_canonical(part) for part in (wrapped, iv, body, tag))
        ):
            raise InvalidCiphertextError(_INVALID)
        return wrapped, iv, body, tag

    def _preflight_envelope_ciphertext(self, ciphertext: bytes) -> None:
        self._parts(ciphertext)


@dataclass(frozen=True, slots=True, init=False, repr=False, eq=False)
class RSAOAEP256AESGCMBackend(RSAOAEP256AESGCMEncryptor, _Reader):
    """Local compact JWE reader/writer; refuses all but the fixed native profile."""

    _private: rsa.RSAPrivateKey

    def __init__(self, private_key: rsa.RSAPrivateKey) -> None:
        RSAOAEP256AESGCMEncryptor.__init__(self, _for_reading(private_key))
        object.__setattr__(self, "_private", private_key)

    def decrypt(self, ciphertext: bytes) -> bytes:
        _classical_only()
        wrapped, iv, body, tag = self._parts(ciphertext)
        try:
            cek = self._private.decrypt(_decode(wrapped), _JWE_OAEP)
            if len(cek) == 32:
                return AESGCM(cek).decrypt(_decode(iv), _decode(body) + _decode(tag), _HEADER)
        except (ValueError, InvalidTag):
            error: Exception = InvalidCiphertextError(_INVALID)
        except _PROVIDER_ERRORS:
            error = BackendUnavailableError(_UNAVAILABLE)
        else:
            error = InvalidCiphertextError(_INVALID)
        raise error
