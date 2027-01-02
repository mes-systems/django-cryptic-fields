"""Bounded batches over the same storage codecs used by scalar field operations."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any, TypeVar, cast

from .._envelope import EnvelopeBackend
from ..errors import (
    BackendUnavailableError,
    BatchFailureReason,
    BatchOperationError,
    InvalidCiphertextError,
    RetryableTransportError,
)
from ..fields import (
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
    _EncryptedField,
    _FieldWrite,
    _resolve_envelope,
)

_MAX_ITEMS = 128
_MAX_BYTES = 8 * 1024 * 1024
_BUILTIN_FIELDS = (
    EncryptedTextField,
    EncryptedCharField,
    EncryptedEmailField,
    EncryptedURLField,
    EncryptedBinaryField,
    EncryptedJSONField,
    EncryptedSmallIntegerField,
    EncryptedIntegerField,
    EncryptedBigIntegerField,
    EncryptedFloatField,
    EncryptedDecimalField,
)

_Position = TypeVar("_Position")


@dataclass(frozen=True, slots=True, repr=False)
class _Value:
    prefix: bytes
    data: bytes
    cost: tuple[int, int] | None


def _groups(
    values: Iterable[tuple[_Position, _Value]], envelope: EnvelopeBackend, *, encrypt: bool
) -> Iterator[tuple[list[tuple[_Position, _Value]], bool]]:
    item_limit = min(_MAX_ITEMS, envelope._limits.max_batch_items)
    byte_limit = min(_MAX_BYTES, envelope._limits.max_batch_bytes)
    pending: list[tuple[_Position, _Value]] = []
    input_bytes = output_bytes = 0

    for item in values:
        value = item[1]
        incoming, outgoing = value.cost or (byte_limit + 1, byte_limit + 1)
        # Include the stored external blind prefix on the ciphertext side.
        incoming += 0 if encrypt else len(value.prefix)
        outgoing += len(value.prefix) if encrypt else 0
        fits = incoming <= byte_limit and outgoing <= byte_limit
        if not fits or input_bytes + incoming > byte_limit or output_bytes + outgoing > byte_limit:
            if pending:
                yield pending, len(pending) > 1
                pending = []
                input_bytes = output_bytes = 0
            if not fits:
                # A stricter aggregate/wire limit must not reject an
                # otherwise valid scalar field operation.
                yield [item], False
                continue
        pending.append(item)
        input_bytes += incoming
        output_bytes += outgoing
        if len(pending) == item_limit:
            yield pending, len(pending) > 1
            pending = []
            input_bytes = output_bytes = 0
    if pending:
        yield pending, len(pending) > 1


def _value(prefix: bytes, data: bytes, envelope: EnvelopeBackend, *, encrypt: bool) -> _Value:
    # Check native wire room at the largest possible position. Never retry
    # a dispatched batch as scalars, even for an unknown result.
    last = min(_MAX_ITEMS, envelope._limits.max_batch_items) - 1
    cost = envelope._batch_item_cost(data, last, encrypt=encrypt, storage_prefix_bytes=len(prefix))
    return _Value(prefix, data, cost)


def prepare_insert_value(
    field: _EncryptedField[Any],
    plaintext: Any,
    wrapper: _FieldWrite,
    envelope: EnvelopeBackend,
) -> _Value:
    prefix, data = field._prepare_storage(plaintext, envelope, wrapper.blind_keyring)
    return _value(prefix, data, envelope, encrypt=True)


def _execute_many(
    envelope: EnvelopeBackend, values: list[bytes], *, encrypt: bool, invalid_storage: str = ""
) -> list[bytes]:
    operation = envelope.encrypt_many if encrypt else envelope.decrypt_many
    try:
        return operation(values)
    except BatchOperationError as exc:
        failure: InvalidCiphertextError | BackendUnavailableError
        if exc.reason is BatchFailureReason.INVALID_CIPHERTEXT and not encrypt:
            failure = InvalidCiphertextError(invalid_storage)
        elif exc.reason is BatchFailureReason.RETRYABLE_TRANSPORT:
            failure = RetryableTransportError("DCF field batch transport failed.")
        elif exc.reason in (
            BatchFailureReason.BACKEND_UNAVAILABLE,
            BatchFailureReason.INVALID_RESULT,
        ):
            failure = BackendUnavailableError("DCF field batch backend unavailable.")
        else:
            # Unknown or unconfirmed provider outcomes are not evidence of
            # invalid storage; preserve the bounded diagnostic, never replay.
            raise
    raise failure from None


def encrypt_field(
    values: Iterable[tuple[int, _Value]], envelope: EnvelopeBackend
) -> Iterator[tuple[int, bytes]]:
    for group, batch in _groups(values, envelope, encrypt=True):
        encoded = (
            _execute_many(envelope, [entry.data for _, entry in group], encrypt=True)
            if batch
            else [envelope.encrypt(group[0][1].data)]
        )
        for (position, entry), token in zip(group, encoded, strict=True):
            yield position, _EncryptedField._finish_storage(entry.prefix, token, envelope)


def decrypt_field(
    field: _EncryptedField[Any], values: list[tuple[_Position, object]]
) -> Iterator[tuple[_Position, Any]]:
    # NULLs are not included. Ensure storage has an exact adapter type
    # before opening an envelope or asking a provider for any result.
    field._check_storage_type(values[0][1])
    envelope = _resolve_envelope(field.policy, field.purpose)
    if not envelope._has_native_sync_batch(encrypt=False):
        for position, value in values:
            field._check_storage_type(value)
            yield position, field._read_storage(cast("bytes | memoryview", value), envelope)
        return
    envelope._check_policy()

    def prepare() -> Iterator[tuple[_Position, _Value]]:
        for position, value in values:
            field._check_storage_type(value)
            storage = field._storage_bytes(cast("bytes | memoryview", value), envelope)
            prefix, token = field._split_storage(storage, envelope)
            yield position, _value(prefix, token, envelope, encrypt=False)

    for group, batch in _groups(prepare(), envelope, encrypt=False):
        decoded = (
            _execute_many(
                envelope,
                [entry.data for _, entry in group],
                encrypt=False,
                invalid_storage=field._invalid_storage,
            )
            if batch
            else [envelope.decrypt(group[0][1].data)]
        )
        for (position, entry), payload in zip(group, decoded, strict=True):
            yield (
                position,
                field._decode_storage_payload(field._verify_storage(entry.prefix, payload)),
            )
