"""Bounded Vault Transit batch wire format. No transport-specific serialization."""

from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from uuid import uuid4

from . import vault
from .errors import BackendUnavailableError, BatchFailureReason, BatchOperationError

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
RETRYABLE_STATUSES = frozenset({429, 502, 503, 504})


@dataclass(frozen=True, slots=True)
class VaultBatch:
    body: bytes = field(repr=False)
    first: int
    count: int
    prefix: str = field(repr=False)
    encrypt: bool
    key_version: int | None = None

    @property
    def indices(self) -> tuple[int, ...]:
        return tuple(range(self.first, self.first + self.count))

    @property
    def response_limit(self) -> int:
        # A legitimate encrypt reply adds key version, nonce/tag overhead and
        # key/reference framing. Allow a generous but bounded response expansion.
        return 64 * 1024 + 8 * len(self.body)

    def fail(self, reason: BatchFailureReason) -> BatchOperationError:
        return BatchOperationError(self.indices, reason=reason)


@dataclass(frozen=True, slots=True)
class _Plan:
    values: tuple[bytes, ...] = field(repr=False)
    item_limit: int
    byte_limit: int
    encrypt: bool
    prefix: str = field(repr=False)
    key_version: int | None

    def __iter__(self) -> Iterator[VaultBatch]:
        item_field = _PLAINTEXT if self.encrypt else _CIPHERTEXT
        end = _row_end(self.encrypt, self.key_version)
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
                    self.encrypt,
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
                self.encrypt,
                self.key_version,
            )


def snapshot(values: Sequence[bytes]) -> tuple[bytes, ...]:
    if isinstance(values, (bytes, bytearray, memoryview, str)) or not isinstance(values, Sequence):
        raise TypeError("Batch input must be a sequence of bytes.")
    return tuple(values)


def _row_end(encrypt: bool, key_version: int | None) -> bytes:
    if key_version is None:
        return _ROW_END
    if not encrypt or type(key_version) is not int or not 1 <= key_version <= 2**31 - 1:
        raise BackendUnavailableError("Invalid pinned Transit key version.")
    return b'","key_version":' + str(key_version).encode("ascii") + b"}"


def preflight(
    values: tuple[bytes, ...], byte_limit: int, encrypt: bool, key_version: int | None = None
) -> None:
    """Check all rows before dispatch, without constructing bodies or consuming a UUID.

    The item count limits each *chunk*, not the input group. Once each single
    row fits, the serializer can always split at a row boundary.
    """
    item_field = _PLAINTEXT if encrypt else _CIPHERTEXT
    framing = (
        len(START + item_field + _REFERENCE + _row_end(encrypt, key_version) + END) + _PREFIX_BYTES
    )
    for index, value in enumerate(values):
        if not isinstance(value, bytes):
            raise TypeError("Every batch item must be bytes.")
        # Check the final single-row frame before allocating Base64 or decoding a
        # purported ciphertext. Invalid types/formats never dispatch a partial batch.
        value_length = 4 * ((len(value) + 2) // 3) if encrypt else len(value)
        if framing + value_length + len(str(index)) > byte_limit:
            raise BatchOperationError((index,), reason=BatchFailureReason.OPERATION_FAILED)
        if not encrypt and not vault._is_native_token(value):
            raise BatchOperationError((index,), reason=BatchFailureReason.INVALID_CIPHERTEXT)


def plan(
    values: Sequence[bytes],
    item_limit: int,
    byte_limit: int,
    encrypt: bool,
    key_version: int | None = None,
) -> _Plan:
    frozen = snapshot(values)
    preflight(frozen, byte_limit, encrypt, key_version)
    return _Plan(frozen, item_limit, byte_limit, encrypt, uuid4().hex + ":", key_version)


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate key in Vault response.")
        result[key] = value
    return result


def parse(batch: VaultBatch, status: int, raw: bytes) -> list[bytes]:
    if status in RETRYABLE_STATUSES:
        raise batch.fail(BatchFailureReason.RETRYABLE_TRANSPORT)
    if status not in DETAIL_STATUSES or (status != 200 and not raw):
        raise batch.fail(BatchFailureReason.BACKEND_UNAVAILABLE)
    reply = None
    try:
        envelope = json.loads(raw, object_pairs_hook=_unique_pairs)
        if isinstance(envelope, dict):
            if status == 200 and envelope.get("errors", []) != []:
                raise batch.fail(BatchFailureReason.INVALID_RESULT)
            payload = envelope.get("data")
            if isinstance(payload, dict):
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
    output_field = "ciphertext" if batch.encrypt else "plaintext"
    values = []
    failed: list[int] = []
    seen: set[int] = set()
    end = batch.first - 1
    for row in reply:
        if not isinstance(row, dict):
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
                if batch.encrypt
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
