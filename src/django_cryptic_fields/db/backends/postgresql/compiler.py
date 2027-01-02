"""Batch encrypted conversions at verified PostgreSQL compiler boundaries."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from itertools import chain, groupby
from typing import Any, cast

from django.db.backends.postgresql.compiler import (
    SQLAggregateCompiler,
    SQLDeleteCompiler,
    SQLUpdateCompiler,
)
from django.db.backends.postgresql.compiler import (
    SQLCompiler as PostgreSQLCompiler,
)
from django.db.backends.postgresql.compiler import (
    SQLInsertCompiler as PostgreSQLInsertCompiler,
)
from django.db.models import JSONField
from django.db.models.expressions import Col
from django.db.models.sql.constants import GET_ITERATOR_CHUNK_SIZE, MULTI

from ...._envelope import EnvelopeBackend
from ....fields import _EncryptedField, _FieldWrite, _require_storage, _resolve_envelope
from ..._field_batches import (
    _BUILTIN_FIELDS,
    _MAX_BYTES,
    _MAX_ITEMS,
    _Target,
    _Value,
    batchable,
    decrypt_across_fields,
    decrypt_field,
    encrypt_across_groups,
    encrypt_field,
    insert_groups,
    insert_target,
    prepare_insert_value,
    shared_targets,
)

__all__ = [
    "SQLAggregateCompiler",
    "SQLCompiler",
    "SQLDeleteCompiler",
    "SQLInsertCompiler",
    "SQLUpdateCompiler",
]

_Converters = dict[int, tuple[list[Any], Any]]
_BatchColumns = dict[int, _EncryptedField[Any]]


def _bound_to(method: Any, instance: object, function: Any) -> bool:
    return (
        getattr(method, "__self__", None) is instance
        and getattr(method, "__func__", None) is function
    )


def _column_plan(converters: _Converters) -> tuple[_BatchColumns, _Converters]:
    encrypted: _BatchColumns = {}
    ordinary: _Converters = {}
    for position, (pipeline, expression) in converters.items():
        # This is deliberately not a test of the output type alone. Aliased
        # expressions and custom chains may depend on upstream converter order.
        if type(expression) is not Col or expression.target is not expression.output_field:
            return {}, converters
        field = expression.target
        if len(pipeline) != 1:
            return {}, converters
        if type(field) in _BUILTIN_FIELDS and _bound_to(
            pipeline[0], field, _EncryptedField.from_db_value
        ):
            encrypted[position] = field
        elif (
            type(field) is JSONField
            and field.decoder is None
            and _bound_to(pipeline[0], field, JSONField.from_db_value)
        ):
            ordinary[position] = (pipeline, expression)
        else:
            # Unknown converters anywhere in the projection stay in their
            # exact row-wise order, including callbacks in app-owned fields.
            return {}, converters
    return encrypted, ordinary


def _storage_size(value: Any) -> int:
    if type(value) is bytes:
        return len(value)
    if type(value) is memoryview:
        return value.nbytes
    return 0


def _read_chunks(
    rows: Iterable[Iterable[Any]], columns: _BatchColumns, limit: int
) -> Iterator[list[list[Any]]]:
    pending: list[list[Any]] = []
    size = 0
    for raw in rows:
        row = list(raw)
        row_size = sum(_storage_size(row[position]) for position in columns)
        if pending and size + row_size > _MAX_BYTES:
            yield pending
            pending = []
            size = 0
        pending.append(row)
        size += row_size
        if len(pending) == limit or size >= _MAX_BYTES:
            yield pending
            pending = []
            size = 0
    if pending:
        yield pending


class SQLCompiler(PostgreSQLCompiler):
    """Batch supported encrypted field reads within actual Django fetch boundaries."""

    def results_iter(
        self,
        results=None,
        tuple_expected=False,
        chunked_fetch=False,
        chunk_size=GET_ITERATOR_CHUNK_SIZE,
    ):
        # Django 5.2–6.1 all flatten fetchmany() before applying converters.
        # ModelIterable has already called execute_sql with the caller's
        # requested chunk size, but does not pass that size here. Preserve
        # the actual fetch boundary rather than reading ahead across it.
        if results is None:
            results = self.execute_sql(MULTI, chunked_fetch=chunked_fetch, chunk_size=chunk_size)
        selections = cast("list[Any]", self.select)
        expressions = [selection[0] for selection in selections[: self.col_count]]
        converters = self.get_converters(expressions)
        columns, ordinary = _column_plan(converters)
        if columns:
            rows = self._fetch_converters(
                results, columns, ordinary, converters, max(1, min(_MAX_ITEMS, chunk_size))
            )
        else:
            rows = chain.from_iterable(results)
            if converters:
                rows = super().apply_converters(rows, converters)

        # Leave composite field shape and tuple handling under Django, just
        # as in the upstream results_iter. Discover converters exactly once.
        if self.has_composite_fields(expressions):
            rows = self.composite_fields_to_tuples(rows, expressions)
        return map(tuple, rows) if tuple_expected else rows

    def _fetch_converters(
        self,
        results: Iterable[Iterable[Iterable[Any]]],
        columns: _BatchColumns,
        ordinary: _Converters,
        all_converters: _Converters,
        limit: int,
    ) -> Iterator[list[Any]]:
        primary_failed = False
        try:
            for fetched in results:
                yield from self._batch_converters(fetched, columns, ordinary, all_converters, limit)
        except Exception:
            primary_failed = True
            raise
        finally:
            # Own cursor cleanup even on early close. A second failure while
            # closing a lost connection must not replace the error already
            # being reported (or expose new diagnostic context). Explicit
            # close/GeneratorExit and exhaustion still report cleanup errors.
            try:
                close = getattr(results, "close", None)
                if callable(close):
                    close()
            except Exception:
                if not primary_failed:
                    raise

    def _batch_converters(
        self,
        rows: Iterable[Iterable[Any]],
        columns: _BatchColumns,
        ordinary: _Converters,
        all_converters: _Converters,
        limit: int,
    ) -> Iterator[list[Any]]:
        for chunk in _read_chunks(rows, columns, limit):
            if len(chunk) == 1 and len(columns) == 1:
                yield from super().apply_converters(chunk, all_converters)
                continue
            by_field: dict[int, tuple[_EncryptedField[Any], list[tuple[tuple[int, int], Any]]]] = {}
            for row, values in enumerate(chunk):
                for column, field in columns.items():
                    value = values[column]
                    if value is not None:
                        _, entries = by_field.setdefault(id(field), (field, []))
                        entries.append(((row, column), value))
            if len(chunk) == 1 and (
                len(by_field) < 2
                or sum(_storage_size(chunk[0][column]) for column in columns) > _MAX_BYTES
            ):
                yield from super().apply_converters(chunk, all_converters)
                continue
            _require_storage(self.connection)
            if len(by_field) > 1:
                for (row, column), value in decrypt_across_fields(by_field.values()):
                    chunk[row][column] = value
            else:
                for field, entries in by_field.values():
                    for (row, column), value in decrypt_field(field, entries):
                        chunk[row][column] = value
            # Finish the DCF chunk before publishing any rows. Leave ordinary
            # stock conversions lazy and row-wise under Django.
            yield from super().apply_converters(chunk, ordinary) if ordinary else chunk


@dataclass(slots=True, repr=False, eq=False)
class _WriteBinding:
    envelope: EnvelopeBackend
    target: _Target
    count: int = 0


@dataclass(frozen=True, slots=True, repr=False)
class _DeferredWrite:
    field: _EncryptedField[Any]
    binding: _WriteBinding
    value: _Value


class SQLInsertCompiler(PostgreSQLInsertCompiler):
    """Batch supported literal inserts while preserving upstream SQL assembly."""

    _dcf_bindings: dict[int, _WriteBinding] | None = None

    def as_sql(self):
        previous = self._dcf_bindings
        self._dcf_bindings = {} if not self.query.raw and len(self.query.objs) > 1 else None
        try:
            return super().as_sql()
        finally:
            self._dcf_bindings = previous

    def prepare_value(self, field, value):
        bindings = self._dcf_bindings
        if (
            bindings is not None
            and type(field) in _BUILTIN_FIELDS
            and type(value) is _FieldWrite
            and value.field is field
            and _bound_to(field.pre_save, field, _EncryptedField.pre_save)
            and _bound_to(field.get_db_prep_save, field, _EncryptedField.get_db_prep_save)
        ):
            _require_storage(self.connection)
            field._check_configuration()
            if value.value is None:
                return field.get_prep_value(None)
            plaintext = field._prepare_plaintext(value.value)
            binding = bindings.get(id(field))
            if (
                binding is None
                or binding.count == _MAX_ITEMS
                or binding.envelope._policy_id != field.policy
                or binding.envelope._purpose != field.purpose
            ):
                envelope = _resolve_envelope(field.policy, field.purpose)
                target = insert_target(envelope)
                if target is None:
                    # Restore the normal preparation boundary for a scalar
                    # route. Don't retain a binding or encode a deferred value.
                    return field._encrypt_storage(plaintext, envelope, value.blind_keyring)
                binding = bindings[id(field)] = _WriteBinding(envelope, target)
            binding.count += 1
            binding.envelope._check_policy()
            # Serialize now, not after later pre_save hooks may have changed a
            # model's mutable logical value. No deferred provider operation
            # starts before Django has called prepare_value for every item.
            prepared = prepare_insert_value(field, plaintext, value, binding.envelope)
            return _DeferredWrite(field, binding, prepared)
        return super().prepare_value(field, value)

    def assemble_as_sql(self, fields, value_rows):
        if not self._dcf_bindings:
            return super().assemble_as_sql(fields, value_rows)
        # The private marker must disappear before PostgreSQL sees UNNEST or
        # VALUES parameters. Leave all statement assembly and conflicts upstream.
        prepared = [list(row) for row in value_rows]
        if len(self._dcf_bindings) > 1:
            self._coalesce_writes(fields, prepared)
        for column, field in enumerate(fields):
            deferred = self._deferred_column(prepared, column, field)
            for binding, group in groupby(deferred, key=lambda entry: entry[1].binding):
                values = ((row, entry.value) for row, entry in group)
                for row, result in encrypt_field(values, binding.envelope):
                    prepared[row][column] = result
        return super().assemble_as_sql(fields, prepared)

    def _coalesce_writes(self, fields: list[Any], rows: list[list[Any]]) -> None:
        columns = [index for index, field in enumerate(fields) if type(field) in _BUILTIN_FIELDS]
        shared = shared_targets(
            {
                entry.binding.target
                for _, entry in self._deferred_column(rows, column, fields[column])
                if batchable(entry.value, entry.binding.target, encrypt=True)
            }
            for column in columns
        )
        if not shared:
            return

        # Walk the *existing* per-field, per-binding grouping across the full
        # statement. Sparse NULLs and the other fields' binding boundaries
        # must not fragment a field's previous legal batch. The coalescer
        # retains at most one bounded pending window, not a row-index window.
        groups = (
            planned
            for column in columns
            for binding, group in groupby(
                self._deferred_column(rows, column, fields[column]),
                key=lambda entry: entry[1].binding,
            )
            if binding.target in shared
            for planned in insert_groups(
                fields[column],
                binding.envelope,
                (((row, column), entry.value) for row, entry in group),
            )
        )
        for (row, column), token in encrypt_across_groups(groups):
            rows[row][column] = token

    @staticmethod
    def _deferred_column(
        rows: list[list[Any]], column: int, field: Any
    ) -> Iterator[tuple[int, _DeferredWrite]]:
        for row, values in enumerate(rows):
            value = values[column]
            if type(value) is _DeferredWrite:
                if value.field is not field:
                    raise TypeError("Invalid DCF insert preparation.")
                yield row, value
            elif type(value) is _FieldWrite:
                raise TypeError("Invalid DCF insert preparation.")
