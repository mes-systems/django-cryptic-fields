"""Validate ordered, complete backend batch results without implying that failed operations had no side effects."""

from asyncio import sleep, to_thread
from collections.abc import Awaitable, Callable, Sequence
from typing import TypeGuard

from ._bytes import is_bytes
from .errors import (
    BackendUnavailableError,
    BatchFailureReason,
    BatchOperationError,
    InvalidCiphertextError,
    RetryableTransportError,
    _is_batch_failure_reason,
)

_Values = tuple[bytes, ...]
_SyncBatch = Callable[[Sequence[bytes]], list[bytes]]
_AsyncBatch = Callable[[Sequence[bytes]], Awaitable[list[bytes]]]


def batch_values(values: Sequence[bytes]) -> _Values:
    if not isinstance(values, Sequence) or isinstance(values, (bytes, bytearray, memoryview, str)):
        raise TypeError("Batch input must be a sequence of bytes values.")
    items = tuple(values)
    for index, value in enumerate(items):
        _validate_item(index, value)
    return items


def _validate_item(index: int, value: object) -> None:
    if not is_bytes(value):
        raise TypeError(f"Batch item at index {index} must be bytes.")


async def async_batch_values(values: Sequence[bytes]) -> _Values:
    if type(values) is not tuple and type(values) is not list:
        # A custom sequence may run arbitrary synchronous code while iterating.
        return await to_thread(batch_values, values)
    # Freeze a builtin list before yielding; no application methods run here.
    items = tuple(values)
    for index, value in enumerate(items):
        if index and index % 1024 == 0:
            await sleep(0)
        _validate_item(index, value)
    return items


def _error(
    exc: Exception, affected: range | tuple[int, ...], *, native: bool
) -> BatchOperationError:
    # Copy only our bounded diagnostics, never the foreign exception or its chain.
    if native and issubclass(type(exc), BatchOperationError):
        # Subclasses may attach provider messages or override attribute access.
        # Admit only the original exception's validated public fields below.
        try:
            indices = getattr(exc, "indices", None)
            reason = getattr(exc, "reason", None)
        except Exception:  # noqa: BLE001 - extension diagnostics are not trusted
            return BatchOperationError((), reason=BatchFailureReason.INVALID_RESULT)
        if (
            type(indices) is tuple
            and all(type(index) is int and index in affected for index in indices)
            and _is_batch_failure_reason(reason)
        ):
            return BatchOperationError(indices, reason=reason)
        reason = BatchFailureReason.INVALID_RESULT
    elif issubclass(type(exc), InvalidCiphertextError):
        reason = BatchFailureReason.INVALID_CIPHERTEXT
    elif issubclass(type(exc), RetryableTransportError):
        reason = BatchFailureReason.RETRYABLE_TRANSPORT
    elif issubclass(type(exc), BackendUnavailableError):
        reason = BatchFailureReason.BACKEND_UNAVAILABLE
    else:
        reason = BatchFailureReason.OPERATION_FAILED
    # When a native operation throws with no attributable positions, this
    # boundary cannot know which chunks were attempted. Do not invent indices.
    return BatchOperationError(() if native else tuple(affected), reason=reason)


def _is_list(value: object) -> TypeGuard[list[object]]:
    return issubclass(type(value), list)


def _complete(result: object, size: int) -> list[bytes]:
    if not _is_list(result) or list.__len__(result) != size:
        raise BatchOperationError(tuple(range(size)), reason=BatchFailureReason.INVALID_RESULT)
    if type(result) is not list:
        # list[bytes] permits subclasses. Read their underlying list contents
        # without calling extension-defined iteration, length or copy methods.
        result = list.copy(result)
    values: list[bytes] = []
    failed: list[int] = []
    for index, value in enumerate(result):
        if is_bytes(value):
            values.append(value)
        else:
            failed.append(index)
    if failed:
        raise BatchOperationError(tuple(failed), reason=BatchFailureReason.INVALID_RESULT)
    return values


def snapshot_batch(operation: _SyncBatch, values: Sequence[bytes]) -> list[bytes]:
    # The sync-only adapter invokes this inside its existing shared gate so a
    # later backend call cannot edit a reusable list before we copy it.
    return _complete(operation(values), len(values))


def _item(value: object, index: int) -> bytes:
    if not is_bytes(value):
        raise BatchOperationError((index,), reason=BatchFailureReason.INVALID_RESULT)
    return value


def sync_batch(
    values: _Values, scalar: Callable[[bytes], bytes], native: _SyncBatch | None
) -> list[bytes]:
    if not values:
        return []
    if native is not None:
        try:
            result = native(values)
        except Exception as exc:  # noqa: BLE001 - extension errors can expose private data
            failure = _error(exc, range(len(values)), native=True)
        else:
            return _complete(result, len(values))
        raise failure from None

    out: list[bytes] = []
    for index, value in enumerate(values):
        try:
            item = scalar(value)
        except Exception as exc:  # noqa: BLE001 - extension errors can expose private data
            failure = _error(exc, (index,), native=False)
        else:
            out.append(_item(item, index))
            continue
        raise failure from None
    return out


async def async_batch(
    values: _Values,
    scalar: Callable[[bytes], Awaitable[bytes]],
    native: _AsyncBatch | None,
) -> list[bytes]:
    if not values:
        return []
    if native is not None:
        try:
            result = await native(values)
        except Exception as exc:  # noqa: BLE001 - extension errors can expose private data
            failure = _error(exc, range(len(values)), native=True)
        else:
            return _complete(result, len(values))
        raise failure from None

    out: list[bytes] = []
    for index, value in enumerate(values):
        # Await one operation at a time; cancelling does not start later items.
        try:
            item = await scalar(value)
        except Exception as exc:  # noqa: BLE001 - extension errors can expose private data
            failure = _error(exc, (index,), native=False)
        else:
            out.append(_item(item, index))
            continue
        raise failure from None
    return out
