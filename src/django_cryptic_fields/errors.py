"""Public exceptions. Applications should not put values or keys in their logs."""


class CrypticFieldsError(Exception):
    """Base for errors reported by this package."""


class ConfigurationError(CrypticFieldsError):
    """An encryption backend or registry is not configured correctly."""


class InvalidCiphertextError(CrypticFieldsError):
    """Ciphertext is invalid or does not authenticate with the chosen backend."""


class BackendUnavailableError(CrypticFieldsError):
    """A configured backend cannot currently perform an operation."""


class RetryableTransportError(BackendUnavailableError):
    """An optional remote backend reports a retryable transport failure."""
