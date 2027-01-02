"""Public DCF errors. Do not log plaintext, ciphertext, keys, or credentials alongside them."""

from collections.abc import Callable
from enum import Enum
from typing import TypeAlias, TypeGuard


class CrypticFieldsError(Exception):
    """Base for errors reported by this package."""


class ConfigurationError(CrypticFieldsError):
    """Invalid, unsupported, or unreadable encryption configuration or policy."""


class BlindIndexCandidateLimitError(CrypticFieldsError):
    """A blinded equality search exceeded its verification budget."""


class InvalidCiphertextError(CrypticFieldsError):
    """Ciphertext is malformed or fails integrity, authentication, or domain validation for the selected backend."""


class BackendUnavailableError(CrypticFieldsError):
    """A configured backend cannot currently perform an operation."""


class RetryableTransportError(BackendUnavailableError):
    """A remote backend reports a retryable transport failure; the outcome can be uncertain."""


class BatchFailureReason(str, Enum):
    """Bounded diagnostic categories; no backend-provided text."""

    OPERATION_FAILED = "operation_failed"
    INVALID_CIPHERTEXT = "invalid_ciphertext"
    RETRYABLE_TRANSPORT = "retryable_transport"
    BACKEND_UNAVAILABLE = "backend_unavailable"
    INVALID_RESULT = "invalid_result"


def _is_batch_failure_reason(value: object) -> TypeGuard[BatchFailureReason]:
    return any(value is member for member in BatchFailureReason)


_BatchErrorFields: TypeAlias = tuple[tuple[int, ...], BatchFailureReason]


class BatchOperationError(CrypticFieldsError):
    """A batch failed without returning results; indices refer to the zero-based input positions.

    Confirmed failed positions are reported when known; otherwise positions from
    an unconfirmed attempt are reported. An empty index tuple means no position
    could be attributed, not that no work occurred. An omitted index establishes
    neither success nor dispatch.
    """

    def __init__(
        self,
        indices: tuple[int, ...],
        *,
        reason: BatchFailureReason = BatchFailureReason.OPERATION_FAILED,
    ) -> None:
        if type(indices) is not tuple:
            raise TypeError("Batch failure indices must be a tuple.")
        if any(type(index) is not int or index < 0 for index in indices):
            raise ValueError("Batch failure indices must be nonnegative integers.")
        if not _is_batch_failure_reason(reason):
            raise TypeError("Unknown batch failure category.")
        self.indices = tuple(sorted(set(indices)))
        self.reason = reason
        super().__init__(f"Batch operation failed ({reason.value}); input indices: {self.indices}.")

    def __reduce__(
        self,
    ) -> tuple[Callable[..., "BatchOperationError"], _BatchErrorFields]:
        # Never serialize the formatted message, chained backend exception or an
        # attribute added by a caller. Build the public error from its typed fields.
        return _restore_batch_error, (self.indices, self.reason)


def _restore_batch_error(
    indices: tuple[int, ...], reason: BatchFailureReason
) -> BatchOperationError:
    return BatchOperationError(indices, reason=reason)
