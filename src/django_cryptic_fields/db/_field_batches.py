"""Bounded batches over the same storage codecs used by scalar field operations."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Any, TypeVar, cast

from .._envelope import EnvelopeBackend, _BatchBudgetError, _Binding, _InvalidResult, _Item
from .._envelope_codec import RouteIdentity
from ..errors import (
    BackendUnavailableError,
    BatchFailureReason,
    BatchOperationError,
    ConfigurationError,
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
_Target = tuple[int, RouteIdentity, tuple[int, int]]


@dataclass(frozen=True, slots=True, repr=False)
class _Value:
    prefix: bytes
    data: bytes
    cost: tuple[int, int] | None


def _groups(
    values: Iterable[tuple[_Position, _Value]],
    limits: tuple[int, int],
    *,
    encrypt: bool,
) -> Iterator[tuple[list[tuple[_Position, _Value]], bool]]:
    item_limit = min(_MAX_ITEMS, limits[0])
    byte_limit = min(_MAX_BYTES, limits[1])
    pending: list[tuple[_Position, _Value]] = []
    input_bytes = output_bytes = 0

    for item in values:
        value = item[1]
        incoming, outgoing = _footprint(value, encrypt=encrypt) or (byte_limit + 1, byte_limit + 1)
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


def _footprint(value: _Value, *, encrypt: bool) -> tuple[int, int] | None:
    if value.cost is None:
        return None
    incoming, outgoing = value.cost
    # Include the stored external blind prefix on the ciphertext side.
    return (
        incoming + (0 if encrypt else len(value.prefix)),
        outgoing + (len(value.prefix) if encrypt else 0),
    )


def _limits(envelope: EnvelopeBackend) -> tuple[int, int]:
    return (
        min(_MAX_ITEMS, envelope._limits.max_batch_items),
        min(_MAX_BYTES, envelope._limits.max_batch_bytes),
    )


def batchable(value: _Value, target: _Target, *, encrypt: bool) -> bool:
    count, size = target[2]
    needed = _footprint(value, encrypt=encrypt)
    return count > 1 and needed is not None and max(needed) <= size


def _value(
    prefix: bytes,
    data: bytes,
    envelope: EnvelopeBackend,
    *,
    encrypt: bool,
    prepared_read: _Item | None = None,
) -> _Value:
    # Check native wire room at the largest possible position. Never retry
    # a dispatched batch as scalars, even for an unknown result.
    last = min(_MAX_ITEMS, envelope._limits.max_batch_items) - 1
    cost = envelope._batch_item_cost(
        data, last, encrypt=encrypt, storage_prefix_bytes=len(prefix), prepared_read=prepared_read
    )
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
        failure = _mapped_batch_error(exc, encrypt=encrypt, invalid_storage=invalid_storage)
        if failure is exc:
            raise
    raise failure from None


def _mapped_batch_error(
    error: BatchOperationError, *, encrypt: bool, invalid_storage: str
) -> InvalidCiphertextError | BackendUnavailableError | BatchOperationError:
    if error.reason is BatchFailureReason.INVALID_CIPHERTEXT and not encrypt:
        return InvalidCiphertextError(invalid_storage)
    if error.reason is BatchFailureReason.RETRYABLE_TRANSPORT:
        return RetryableTransportError("DCF field batch transport failed.")
    if error.reason in (BatchFailureReason.BACKEND_UNAVAILABLE, BatchFailureReason.INVALID_RESULT):
        return BackendUnavailableError("DCF field batch backend unavailable.")
    # Unknown or unconfirmed provider outcomes are not evidence of invalid
    # storage; preserve the bounded diagnostic, never replay.
    return error


def encrypt_field(
    values: Iterable[tuple[int, _Value]], envelope: EnvelopeBackend
) -> Iterator[tuple[int, bytes]]:
    for group, batch in _groups(values, _limits(envelope), encrypt=True):
        encoded = (
            _execute_many(envelope, [entry.data for _, entry in group], encrypt=True)
            if batch
            else [envelope.encrypt(group[0][1].data)]
        )
        for (position, entry), token in zip(group, encoded, strict=True):
            yield position, _EncryptedField._finish_storage(entry.prefix, token, envelope)


def decrypt_field(
    field: _EncryptedField[Any],
    values: list[tuple[_Position, object]],
    envelope: EnvelopeBackend | None = None,
    *,
    native: bool | None = None,
) -> Iterator[tuple[_Position, Any]]:
    # NULLs are not included. Ensure storage has an exact adapter type
    # before opening an envelope or asking a provider for any result.
    field._check_storage_type(values[0][1])
    if envelope is None:
        envelope = _resolve_envelope(field.policy, field.purpose)
    if native is None:
        native = envelope._has_native_sync_batch(encrypt=False)
    if not native:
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

    for group, batch in _groups(prepare(), _limits(envelope), encrypt=False):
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


def _target(envelope: EnvelopeBackend, binding: _Binding) -> _Target | None:
    provider = envelope._registry._native_sync_provider(binding.alias)
    # The envelope (and therefore the provider/adapter) remains alive until
    # the whole SQL chunk is processed. Equal keys, mounts, and alias names
    # are not evidence of the same provider or auth configuration.
    # Do not let a field with a tighter batch budget reduce the existing
    # throughput of other fields on the same backend. The ORM's own caps are
    # applied before grouping so equivalent effective limits can still share.
    return (id(provider), binding.route, _limits(envelope)) if provider is not None else None


def insert_target(envelope: EnvelopeBackend) -> _Target | None:
    return _target(envelope, envelope._bindings[envelope._keyring.active_alias])


def shared_targets(fields: Iterable[set[_Target]]) -> set[_Target]:
    seen: set[_Target] = set()
    shared: set[_Target] = set()
    for targets in fields:
        mergeable = {target for target in targets if target[2][0] > 1}
        shared.update(seen.intersection(mergeable))
        seen.update(mergeable)
    return shared


@dataclass(frozen=True, slots=True, repr=False)
class _Cell:
    field: _EncryptedField[Any]
    envelope: EnvelopeBackend
    value: _Value
    prepared_read: _Item | None = None

    def prepare(self, *, encrypt: bool) -> _Item:
        if self.prepared_read is not None:
            return self.prepared_read
        return self.envelope._prepare(self.value.data, encrypt=encrypt)

    def scalar(self, *, encrypt: bool) -> bytes:
        operation = self.envelope.encrypt if encrypt else self.envelope.decrypt
        return operation(self.value.data)

    def stored_or_decoded(self, result: bytes, *, encrypt: bool) -> Any:
        if encrypt:
            return self.field._finish_storage(self.value.prefix, result, self.envelope)
        return self.field._decode_storage_payload(
            self.field._verify_storage(self.value.prefix, result)
        )


def _dispatch_cells(cells: list[_Cell], *, encrypt: bool, byte_limit: int) -> list[bytes]:
    """Use a single ordered registry batch, then finish under each envelope."""
    for cell in cells:
        cell.envelope._check_policy()
    items = [cell.prepare(encrypt=encrypt) for cell in cells]
    first = items[0].binding
    target = _target(cells[0].envelope, first)
    if target is None or any(
        _target(cell.envelope, item.binding) != target
        for cell, item in zip(cells[1:], items[1:], strict=True)
    ):
        raise ConfigurationError("Incompatible DCF native batch bindings.")
    registry = cells[0].envelope._registry
    operation = registry.encrypt_many if encrypt else registry.decrypt_many
    native = tuple(item.value for item in items)
    try:
        # Every item is framed/parsed before anything gets sent. The same
        # exact provider and route apply to the entire batch. Vault's own
        # planner still preflights input and splits on its native wire limits.
        if first.check_batch is not None:
            first.check_batch(native, encrypt=encrypt)
        raw = operation(native, backend=first.alias)
    except BatchOperationError as exc:
        index = exc.indices[0] if exc.indices else 0
        if index >= len(cells):
            failure: Exception = BackendUnavailableError("DCF field batch backend unavailable.")
        else:
            failure = _mapped_batch_error(
                exc, encrypt=encrypt, invalid_storage=cells[index].field._invalid_storage
            )
        if failure is exc:
            raise
    else:
        return _finish_cells(cells, items, raw, encrypt=encrypt, byte_limit=byte_limit)
    raise failure from None


def _finish_cells(
    cells: list[_Cell], items: list[_Item], raw: list[bytes], *, encrypt: bool, byte_limit: int
) -> list[bytes]:
    result: list[bytes] = []
    remaining = min(_MAX_BYTES, byte_limit)
    for cell, item, value in zip(cells, items, raw, strict=True):
        external_prefix = len(cell.value.prefix) if encrypt else 0
        try:
            admitted = cell.envelope._finish(
                item.binding, value, encrypt=encrypt, remaining=remaining - external_prefix
            )
        except InvalidCiphertextError:
            failure: Exception = InvalidCiphertextError(cell.field._invalid_storage)
        except _InvalidResult:
            failure = BackendUnavailableError("DCF field batch backend unavailable.")
        except _BatchBudgetError:
            failure = BatchOperationError((), reason=BatchFailureReason.OPERATION_FAILED)
        else:
            result.append(admitted)
            remaining -= len(admitted) + external_prefix
            continue
        raise failure from None
    return result


def _group_usage(cells: Iterable[_Cell], *, encrypt: bool) -> tuple[int, int, int] | None:
    count = incoming = outgoing = 0
    for cell in cells:
        needed = _footprint(cell.value, encrypt=encrypt)
        if needed is None:
            return None
        count += 1
        incoming += needed[0]
        outgoing += needed[1]
    return count, incoming, outgoing


def _within_limits(usage: tuple[int, int, int] | None, limits: tuple[int, int]) -> bool:
    return usage is not None and usage[0] <= limits[0] and max(usage[1:]) <= limits[1]


def _one_wire_group(cells: Iterable[_Cell], *, encrypt: bool) -> bool:
    lengths: list[int] = []
    first: _Binding | None = None
    for cell in cells:
        item = cell.prepared_read
        if item is None:
            binding = cell.envelope._bindings[cell.envelope._keyring.active_alias]
            length = binding.inner_prefix_size + len(cell.value.data)
        else:
            binding = item.binding
            length = len(item.value)
        if first is None:
            first = binding
        lengths.append(length)
    assert first is not None
    return first.batch_group_fits is None or first.batch_group_fits(tuple(lengths), encrypt=encrypt)


def _merge_groups(
    groups: Iterable[tuple[_Target, dict[_Position, _Cell]]], *, encrypt: bool
) -> Iterator[dict[_Position, _Cell]]:
    """Merge only intact existing field batches; never fragment one to make room.

    At most one bounded window of pending cells lives across the statement.
    Disjoint fields also fence distinct resolver snapshots of the same field.
    A merge must fit one native wire request (when the provider has a wire
    cap), so references and pinned version digits cannot add more HTTP calls.
    """
    pending: dict[_Target, dict[_Position, _Cell]] = {}
    for target, cells in groups:
        limits = target[2]
        usage = _group_usage(cells.values(), encrypt=encrypt)
        if limits[0] == 1 or not _within_limits(usage, limits):
            yield cells
            continue
        old = pending.pop(target, None)
        if old is not None:
            joined = {**old, **cells}
            if (
                {id(cell.field) for cell in old.values()}.isdisjoint(
                    id(cell.field) for cell in cells.values()
                )
                and _within_limits(_group_usage(joined.values(), encrypt=encrypt), limits)
                and _one_wire_group(joined.values(), encrypt=encrypt)
            ):
                cells = joined
            else:
                yield old
        # Never retain an unbounded collection of per-provider pending groups.
        while pending and not _within_limits(
            _group_usage(
                (cell for group in (*pending.values(), cells) for cell in group.values()),
                encrypt=encrypt,
            ),
            (_MAX_ITEMS, _MAX_BYTES),
        ):
            yield pending.pop(next(iter(pending)))
        pending[target] = cells
    yield from pending.values()


def _run_group(cells: dict[_Position, _Cell], *, encrypt: bool) -> Iterator[tuple[_Position, Any]]:
    ready = list(cells.values())
    first = ready[0]
    if len(ready) == 1:
        result = [first.scalar(encrypt=encrypt)]
    elif all(cell.field is first.field and cell.envelope is first.envelope for cell in ready):
        # Unmerged groups use exactly the existing field path and registry
        # contract; there is no need to reassemble their authenticated frames.
        result = _execute_many(
            first.envelope,
            [cell.value.data for cell in ready],
            encrypt=encrypt,
            invalid_storage=first.field._invalid_storage,
        )
    else:
        result = _dispatch_cells(ready, encrypt=encrypt, byte_limit=_limits(first.envelope)[1])
    for position, cell, value in zip(cells, ready, result, strict=True):
        yield position, cell.stored_or_decoded(value, encrypt=encrypt)


def _partition_cells(
    cells: dict[_Position, _Cell], *, encrypt: bool
) -> Iterator[dict[_Position, _Cell]]:
    # The source contains one proof-compatible provider/route and budget.
    # Keep each field's existing grouping intact, regardless of row ordering.
    per_field: dict[tuple[int, int], dict[_Position, _Cell]] = {}
    for position, cell in cells.items():
        per_field.setdefault((id(cell.field), id(cell.envelope)), {})[position] = cell
    for field in per_field.values():
        first = next(iter(field.values()))
        values = ((position, cell.value) for position, cell in field.items())
        for group, _ in _groups(values, _limits(first.envelope), encrypt=encrypt):
            yield {position: field[position] for position, _ in group}


def _run_cells(
    target: _Target, cells: dict[_Position, _Cell], *, encrypt: bool
) -> Iterator[tuple[_Position, Any]]:
    groups = ((target, group) for group in _partition_cells(cells, encrypt=encrypt))
    for group in _merge_groups(groups, encrypt=encrypt):
        yield from _run_group(group, encrypt=encrypt)


def insert_groups(
    field: _EncryptedField[Any],
    envelope: EnvelopeBackend,
    values: Iterable[tuple[_Position, _Value]],
) -> Iterator[tuple[_Target, dict[_Position, _Cell]]]:
    """Yield the original groups of one proven field-write binding snapshot."""
    target = insert_target(envelope)
    if target is None:
        raise ConfigurationError("Invalid DCF native insert binding.")
    for group, _ in _groups(values, _limits(envelope), encrypt=True):
        yield target, {position: _Cell(field, envelope, value) for position, value in group}


def encrypt_across_groups(
    groups: Iterable[tuple[_Target, dict[_Position, _Cell]]],
    *,
    before_dispatch: Callable[[], None] | None = None,
) -> Iterator[tuple[_Position, bytes]]:
    for group in _merge_groups(groups, encrypt=True):
        if before_dispatch is not None:
            before_dispatch()
        yield from _run_group(group, encrypt=True)


def encrypt_across_fields(
    values: Iterable[tuple[_Position, _EncryptedField[Any], EnvelopeBackend, _Value]],
) -> Iterator[tuple[_Position, bytes]]:
    """Encrypt prepared cells in a caller-owned bounded group of field snapshots."""
    buckets: dict[_Target, dict[_Position, _Cell]] = {}
    for position, field, envelope, value in values:
        target = insert_target(envelope)
        if target is None:
            raise ConfigurationError("Invalid DCF native insert binding.")
        buckets.setdefault(target, {})[position] = _Cell(field, envelope, value)
    groups = (
        (target, group)
        for target, cells in buckets.items()
        for group in _partition_cells(cells, encrypt=True)
    )
    yield from encrypt_across_groups(groups)


def decrypt_across_fields(
    fields: Iterable[tuple[_EncryptedField[Any], list[tuple[_Position, object]]]],
) -> Iterator[tuple[_Position, Any]]:
    resolved: list[
        tuple[_EncryptedField[Any], list[tuple[_Position, object]], EnvelopeBackend, set[_Target]]
    ] = []
    for field, entries in fields:
        field._check_storage_type(entries[0][1])
        envelope = _resolve_envelope(field.policy, field.purpose)
        targets = {
            target
            for binding in envelope._bindings.values()
            if (target := _target(envelope, binding)) is not None
        }
        resolved.append((field, entries, envelope, targets))

    shared = shared_targets(targets for _, _, _, targets in resolved)
    if not shared:
        # Common local-only / different-provider paths retain their existing
        # per-field scalar or batching behavior without reparsing values.
        for field, entries, envelope, targets in resolved:
            yield from decrypt_field(field, entries, envelope, native=bool(targets))
        return

    buckets: dict[_Target, dict[_Position, _Cell]] = {}
    work: list[
        tuple[_Target | None, dict[_Position, _Cell]]
        | tuple[_EncryptedField[Any], list[tuple[_Position, object]], EnvelopeBackend, bool]
    ] = []
    for field, entries, envelope, targets in resolved:
        if shared.isdisjoint(targets):
            work.append((field, entries, envelope, bool(targets)))
            continue
        envelope._check_policy()
        cells: dict[_Position, _Cell] = {}
        target: _Target | None = None
        homogeneous = True
        for position, stored in entries:
            field._check_storage_type(stored)
            value = field._storage_bytes(cast("bytes | memoryview", stored), envelope)
            prefix, token = field._split_storage(value, envelope)
            parsed = envelope._prepare(token, encrypt=False)
            route = _target(envelope, parsed.binding)
            prepared = _value(prefix, token, envelope, encrypt=False, prepared_read=parsed)
            cells[position] = _Cell(field, envelope, prepared, parsed)
            if (
                route is None
                or route not in shared
                or not batchable(prepared, route, encrypt=False)
            ):
                homogeneous = False
            elif target is None:
                target = route
            elif target != route:
                homogeneous = False
        if not homogeneous or target is None:
            # Keep the original grouping of the WHOLE field. Extracting a
            # historical route or scalar-valid over-budget cell can shift the
            # adjacent native groups' boundaries and add requests. The other
            # fields may still share. Reuse the already snapped storage bytes.
            work.append((None, cells))
        elif target not in buckets:
            buckets[target] = cells
            work.append((target, cells))
        else:
            buckets[target].update(cells)

    # Evaluate groups in order of their first input, including standalone
    # fields. Nothing is published until the whole bounded chunk is converted.
    for operation in work:
        if len(operation) == 2:
            target, cells = operation
            if target is None:
                for group in _partition_cells(cells, encrypt=False):
                    yield from _run_group(group, encrypt=False)
            else:
                yield from _run_cells(target, cells, encrypt=False)
        else:
            field, entries, envelope, native = operation
            yield from decrypt_field(field, entries, envelope, native=native)
