"""Public encryption APIs and lazily loaded Django fields.

Importing the package does not configure Django, start maintenance jobs, or
contact an encryption provider. Django fields require configured settings.
"""

from typing import TYPE_CHECKING

from ._blind_index import BlindIndexKeyring, BlindIndexNormalization
from ._envelope import EnvelopeBackend, EnvelopeLimits
from ._envelope_codec import EnvelopeSuite, RouteIdentity
from ._keyring import KeyringSnapshot
from ._pqc_policy import InsecureFallbacks
from .aead import AESGCMBackend
from .core import (
    AsyncBatchCryptoBackend,
    AsyncCryptoBackend,
    BackendRegistry,
    BatchCryptoBackend,
    CryptoBackend,
)
from .errors import (
    BackendUnavailableError,
    BatchFailureReason,
    BatchOperationError,
    BlindIndexCandidateLimitError,
    ConfigurationError,
    CrypticFieldsError,
    InvalidCiphertextError,
    RetryableTransportError,
)
from .fernet import FernetBackend
from .hpke import MLKEM1024HPKEBackend, MLKEM1024HPKEEncryptor
from .rsa import (
    RSAOAEP256AESGCMBackend,
    RSAOAEP256AESGCMEncryptor,
    RSAOAEPBackend,
    RSAOAEPEncryptor,
)
from .xchacha import XChaCha20Poly1305Backend

if TYPE_CHECKING:
    from .bulk_update import abulk_update_encrypted, bulk_update_encrypted
    from .fields import (
        EncryptedBigIntegerField,
        EncryptedBinaryField,
        EncryptedCharField,
        EncryptedDecimalField,
        EncryptedEmailField,
        EncryptedFloatField,
        EncryptedIntegerField,
        EncryptedJSONField,
        EncryptedSmallIntegerField,
        EncryptedTextField,
        EncryptedURLField,
    )

__all__ = [
    "AESGCMBackend",
    "AsyncBatchCryptoBackend",
    "AsyncCryptoBackend",
    "BackendRegistry",
    "BackendUnavailableError",
    "BatchCryptoBackend",
    "BatchFailureReason",
    "BatchOperationError",
    "BlindIndexCandidateLimitError",
    "BlindIndexKeyring",
    "BlindIndexNormalization",
    "ConfigurationError",
    "CrypticFieldsError",
    "CryptoBackend",
    "EncryptedBigIntegerField",
    "EncryptedBinaryField",
    "EncryptedCharField",
    "EncryptedDecimalField",
    "EncryptedEmailField",
    "EncryptedFloatField",
    "EncryptedIntegerField",
    "EncryptedJSONField",
    "EncryptedSmallIntegerField",
    "EncryptedTextField",
    "EncryptedURLField",
    "EnvelopeBackend",
    "EnvelopeLimits",
    "EnvelopeSuite",
    "FernetBackend",
    "InsecureFallbacks",
    "InvalidCiphertextError",
    "KeyringSnapshot",
    "MLKEM1024HPKEBackend",
    "MLKEM1024HPKEEncryptor",
    "RSAOAEP256AESGCMBackend",
    "RSAOAEP256AESGCMEncryptor",
    "RSAOAEPBackend",
    "RSAOAEPEncryptor",
    "RetryableTransportError",
    "RouteIdentity",
    "XChaCha20Poly1305Backend",
    "abulk_update_encrypted",
    "bulk_update_encrypted",
]


def __getattr__(name: str):
    if name.startswith("Encrypted") and name in __all__:
        from . import fields

        return getattr(fields, name)
    if name in {"abulk_update_encrypted", "bulk_update_encrypted"}:
        from . import bulk_update

        return getattr(bulk_update, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
