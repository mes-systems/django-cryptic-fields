"""Plan and validate bounded Vault Transit batch wire requests independently of the transport."""

from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from itertools import islice
from typing import Literal
from uuid import uuid4

from . import vault
from ._bytes import base_bytes, is_bytes
from ._vault_response import RETRYABLE_STATUSES, successful_section, unique_pairs
from .errors import (
    BackendUnavailableError,
    BatchFailureReason,
    BatchOperationError,
    ConfigurationError,
)

START = b'{"batch_input":['
END = b"]}"
_PLAINTEXT = b'{"plaintext":"'
_CIPHERTEXT = b'{"ciphertext":"'
_REFERENCE = b'","reference":"'
_ROW_END = b'"}'
_PREFIX_BYTES = 32 + 1  # UUID.hex + ":"
MAX_BATCH_ITEMS = 1024
MAX_BATCH_BYTES = 1024 * 1024
DETAIL_STATUSES = frozenset({200, 400, 500})
_MAX_REWRAP_BYTES = 8 * MAX_BATCH_BYTES
_Operation = Literal["encrypt", "decrypt", "rewrap"]


@dataclass(frozen=True, slots=True)
class VaultBatch:
    body: bytes = field(repr=False)
    first: int
    count: int
    prefix: str = field(repr=False)
    operation: _Operation
    key_version: int | None = None

    @property
    def encrypt(self) -> bool:
        return self.operation == "encrypt"

    @property
    def indices(self) -> tuple[int, ...]:
        return tuple(range(self.first, self.first + self.count))

    @property
    def response_limit(self) -> int:
        return response_limit_for_body_size(len(self.body))

    def fail(self, reason: BatchFailureReason) -> BatchOperationError:
        return BatchOperationError(self.indices, reason=reason)


@dataclass(frozen=True, slots=True)
class _Plan:
    values: tuple[bytes, ...] = field(repr=False)
    item_limit: int
    byte_limit: int
    operation: _Operation
    prefix: str = field(repr=False)
    key_version: int | None

    @property
    def encrypt(self) -> bool:
        return self.operation == "encrypt"

    def __iter__(self) -> Iterator[VaultBatch]:
        item_field = _PLAINTEXT if self.encrypt else _CIPHERTEXT
        end = _row_end(self.operation, self.key_version)
        rows: list[bytes] = []
        size = len(START) + len(END)
        for index, value in enumerate(self.values):
            # Validated ASCII base64/ciphertext alphabet and locally constructed
            # reference need no JSON escaping. Feed exactly these bytes to HTTP.
            value_ascii = vault._encrypt_input(value).encode("ascii") if self.encrypt else value
            ref = f"{self.prefix}{index}".encode("ascii")
            row = item_field + value_ascii + _REFERENCE + ref + end
            if rows and (len(rows) >= self.item_limit or size + 1 + len(row) > self.byte_limit):
                yield VaultBatch(
                    START + b",".join(rows) + END,
                    index - len(rows),
                    len(rows),
                    self.prefix,
                    self.operation,
                    self.key_version,
                )
                rows = []
                size = len(START) + len(END)
            size += bool(rows) + len(row)
            rows.append(row)
        if rows:
            yield VaultBatch(
                START + b",".join(rows) + END,
                len(self.values) - len(rows),
                len(rows),
                self.prefix,
                self.operation,
                self.key_version,
            )


def _require_sequence(values: Sequence[bytes]) -> None:
    if isinstance(values, (bytes, bytearray, memoryview, str)) or not isinstance(values, Sequence):
        raise TypeError("Batch input must be a sequence of bytes.")


def snapshot(values: Sequence[bytes]) -> tuple[bytes, ...]:
    _require_sequence(values)
    return tuple(values)


def _row_end(operation: _Operation, key_version: int | None) -> bytes:
    if key_version is None:
        return _ROW_END
    if operation == "decrypt" or type(key_version) is not int or not 1 <= key_version <= 2**31 - 1:
        raise BackendUnavailableError("Invalid pinned Transit key version.")
    return b'","key_version":' + str(key_version).encode("ascii") + b"}"


def preflight(
    values: tuple[bytes, ...], byte_limit: int, encrypt: bool, key_version: int | None = None
) -> None:
    _preflight(values, byte_limit, "encrypt" if encrypt else "decrypt", key_version)


def _preflight(
    values: tuple[bytes, ...], byte_limit: int, operation: _Operation, key_version: int | None
) -> None:
    """Check every single-row wire size and format before dispatch."""
    encrypt = operation == "encrypt"
    for index, value in enumerate(values):
        if not is_bytes(value):
            raise TypeError("Every batch item must be bytes.")
        # Check the final single-row frame before allocating Base64 or decoding a
        # purported ciphertext. Invalid types/formats never dispatch a partial batch.
        if not fits_item(bytes.__len__(value), index, byte_limit, operation, key_version):
            raise BatchOperationError((index,), reason=BatchFailureReason.OPERATION_FAILED)
        if not encrypt and not vault._is_native_token(value):
            raise BatchOperationError((index,), reason=BatchFailureReason.INVALID_CIPHERTEXT)


def _item_body_size(length: int, index: int, operation: _Operation, key_version: int | None) -> int:
    encrypt = operation == "encrypt"
    item_field = _PLAINTEXT if encrypt else _CIPHERTEXT
    framing = (
        len(START + item_field + _REFERENCE + _row_end(operation, key_version) + END)
        + _PREFIX_BYTES
    )
    value_length = 4 * ((length + 2) // 3) if encrypt else length
    return framing + value_length + len(str(index))


def fits_item(
    length: int, index: int, byte_limit: int, operation: _Operation, key_version: int | None
) -> bool:
    return _item_body_size(length, index, operation, key_version) <= byte_limit


def fits_group(
    lengths: tuple[int, ...],
    item_limit: int,
    byte_limit: int,
    operation: _Operation,
    key_version: int | None,
) -> bool:
    """Test whether validated item sizes fit one request without materializing its body."""
    if len(lengths) > item_limit:
        return False
    wrapper = len(START) + len(END)
    size = wrapper + sum(
        _item_body_size(length, index, operation, key_version) - wrapper + bool(index)
        for index, length in enumerate(lengths)
    )
    return size <= byte_limit


def response_limit_for_body_size(length: int) -> int:
    # A legitimate encrypt reply adds key version, nonce/tag overhead and
    # key/reference framing. Allow a generous but bounded response expansion.
    return 64 * 1024 + 8 * length


def item_response_bound(
    length: int, index: int, byte_limit: int, operation: _Operation, key_version: int | None
) -> int | None:
    size = _item_body_size(length, index, operation, key_version)
    # A multi-item body is no bigger than the sum of its complete single-item
    # bodies. The same holds for admitted HTTP response sizes over any split.
    return response_limit_for_body_size(size) if size <= byte_limit else None


def plan(
    values: Sequence[bytes],
    item_limit: int,
    byte_limit: int,
    encrypt: bool,
    key_version: int | None = None,
) -> _Plan:
    return _plan(
        snapshot(values), item_limit, byte_limit, "encrypt" if encrypt else "decrypt", key_version
    )


def _plan(
    values: tuple[bytes, ...],
    item_limit: int,
    byte_limit: int,
    operation: _Operation,
    key_version: int | None,
) -> _Plan:
    _preflight(values, byte_limit, operation, key_version)
    # Normalize only after whole-input size/format admission, so subclass
    # overrides cannot alter row bytes or the measured wire budget.
    frozen = tuple(base_bytes(value) for value in values)
    return _Plan(frozen, item_limit, byte_limit, operation, uuid4().hex + ":", key_version)


def rewrap_plan(
    values: Sequence[bytes], item_limit: int, byte_limit: int, source: int, target: int
) -> _Plan:
    from ._vault_pqc import ciphertext_version

    if type(source) is not int or type(target) is not int or not 1 <= source < target <= 2**31 - 1:
        raise ConfigurationError("Invalid source and target Transit rewrap versions.")

    _require_sequence(values)
    pending = []
    total = 0
    # Each call carries at most 1024 values / 8 MiB of native ciphertext,
    # separate from the per-request item and encoded JSON limits.
    for index, value in enumerate(islice(values, MAX_BATCH_ITEMS + 1)):
        if index == MAX_BATCH_ITEMS:
            raise BatchOperationError((), reason=BatchFailureReason.OPERATION_FAILED)
        if not is_bytes(value):
            raise TypeError("Every batch item must be bytes.")
        total += bytes.__len__(value)
        if total > _MAX_REWRAP_BYTES:
            raise BatchOperationError((), reason=BatchFailureReason.OPERATION_FAILED)
        pending.append(value)

    frozen = _plan(tuple(pending), item_limit, byte_limit, "rewrap", target)
    for index, value in enumerate(frozen.values):
        try:
            if ciphertext_version(value) == source:
                continue
        except BackendUnavailableError:
            pass
        raise BatchOperationError((index,), reason=BatchFailureReason.INVALID_CIPHERTEXT)
    return frozen


def parse(batch: VaultBatch, status: int, raw: bytes) -> list[bytes]:
    if status in RETRYABLE_STATUSES:
        raise batch.fail(BatchFailureReason.RETRYABLE_TRANSPORT)
    if status not in DETAIL_STATUSES or (status != 200 and not raw):
        raise batch.fail(BatchFailureReason.BACKEND_UNAVAILABLE)
    reply = None
    try:
        envelope = json.loads(raw, object_pairs_hook=unique_pairs)
        if isinstance(envelope, dict):
            payload = (
                successful_section(envelope, "data") if status == 200 else envelope.get("data")
            )
            if isinstance(payload, dict) and (
                batch.operation != "rewrap" or "plaintext" not in payload
            ):
                reply = payload.get("batch_results")
    except (ValueError, RecursionError):
        pass
    if not isinstance(reply, list) or len(reply) > batch.count:
        reason = (
            BatchFailureReason.INVALID_RESULT
            if status == 200
            else BatchFailureReason.BACKEND_UNAVAILABLE
        )
        raise batch.fail(reason)

    indices = batch.indices
    expected = {f"{batch.prefix}{i}": i for i in indices}
    ciphertext_result = batch.operation != "decrypt"
    output_field = "ciphertext" if ciphertext_result else "plaintext"
    values = []
    failed: list[int] = []
    seen: set[int] = set()
    end = batch.first - 1
    for row in reply:
        if not isinstance(row, dict) or (batch.operation == "rewrap" and "plaintext" in row):
            raise batch.fail(BatchFailureReason.INVALID_RESULT)
        ref = row.get("reference")
        index = expected.get(ref) if isinstance(ref, str) else None
        # Enforce the documented request order as well as a unique known reference.
        if index is None or index <= end:
            raise batch.fail(BatchFailureReason.INVALID_RESULT)
        end = index
        seen.add(index)
        wire_value = row.get(output_field)
        if "error" in row:
            message = row["error"]
            if not isinstance(message, str) or not message:
                raise batch.fail(BatchFailureReason.INVALID_RESULT)
            if wire_value not in (None, ""):
                raise batch.fail(BatchFailureReason.INVALID_RESULT)
            failed.append(index)
            continue
        if not isinstance(wire_value, str):
            raise batch.fail(BatchFailureReason.INVALID_RESULT)
        value = None
        try:
            if batch.key_version is not None:
                from ._vault_pqc import require_ciphertext_version

                require_ciphertext_version(wire_value, batch.key_version, row.get("key_version"))
            value = (
                vault._encrypt_output(wire_value)
                if ciphertext_result
                else vault._decrypt_output(wire_value)
            )
        except BackendUnavailableError:
            pass
        if value is None:
            raise batch.fail(BatchFailureReason.INVALID_RESULT)
        values.append(value)

    if status != 200 and not failed:
        raise batch.fail(BatchFailureReason.BACKEND_UNAVAILABLE)
    if failed or len(seen) != batch.count:
        uncertain = tuple(i for i in indices if i not in seen or i in failed)
        reason = (
            BatchFailureReason.OPERATION_FAILED
            if len(seen) == batch.count
            else BatchFailureReason.INVALID_RESULT
        )
        raise BatchOperationError(uncertain, reason=reason)
    return values
