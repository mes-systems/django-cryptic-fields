"""Explicit literal encrypted bulk updates using the opt-in PostgreSQL backend."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from copy import copy
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from decimal import Decimal
from itertools import groupby, islice
from sys import getsizeof
from typing import Any, cast
from uuid import UUID
from zoneinfo import ZoneInfo

from asgiref.sync import sync_to_async
from django.conf import settings
from django.core.exceptions import EmptyResultSet, FieldDoesNotExist, FullResultSet, ValidationError
from django.db import DatabaseError, connections, models, router, transaction
from django.db import utils as db_errors
from django.db.backends.base.base import BaseDatabaseWrapper
from django.db.models.expressions import BaseExpression, Col, RawSQL
from django.db.models.functions import Cast
from django.db.models.lookups import Lookup, Transform
from django.db.models.query import ModelIterable
from django.db.models.sql import Query
from django.db.models.sql.datastructures import BaseTable, Join
from django.db.models.sql.where import ExtraWhere, NothingNode, WhereNode

from ._envelope import EnvelopeBackend
from ._field_codecs import _decode_json, _encode_json
from ._pqc_policy import InsecureFallbacks, resolve_pqc_policy
from .db._field_batches import (
    _BUILTIN_FIELDS,
    _MAX_ITEMS,
    _Target,
    _Value,
    encrypt_across_groups,
    insert_groups,
    insert_target,
    prepare_insert_value,
)
from .errors import ConfigurationError
from .fields import _EncryptedField, _FieldWrite, _resolve_envelope

__all__ = ["abulk_update_encrypted", "bulk_update_encrypted"]

_ENGINE = "django_cryptic_fields.db.backends.postgresql"
_MAX_CELLS = 65_536
_MAX_BIND_PARAMS = 65_535
_MAX_STAGED_BYTES = 64 * 1024 * 1024
_QUERY_ERROR = "DCF bulk_update requires an ordinary row-filtered queryset on a single model table."
_VALUE_ERROR = "DCF bulk_update requires explicit literal field values."
_STAGE_ERROR = "DCF bulk_update staging limit exceeded; use smaller calls."
_LITERALS = (bool, int, float, str, bytes, Decimal, UUID, date, datetime, time, timedelta)
_PK_FIELDS = (
    models.AutoField,
    models.BigAutoField,
    models.SmallAutoField,
    models.IntegerField,
    models.BigIntegerField,
    models.SmallIntegerField,
    models.PositiveIntegerField,
    models.PositiveBigIntegerField,
    models.PositiveSmallIntegerField,
    models.UUIDField,
    models.CharField,
    models.TextField,
)
_Policy = tuple[bool, frozenset[InsecureFallbacks]]
_SETTINGS_ERROR = "DCF bulk_update policy or resolver configuration changed."
_DB_ERRORS = (
    db_errors.DataError,
    db_errors.IntegrityError,
    db_errors.InternalError,
    db_errors.NotSupportedError,
    db_errors.OperationalError,
    db_errors.ProgrammingError,
)


@dataclass(frozen=True, repr=False, slots=True)
class _Column:
    field: models.Field
    encrypted: bool
    signature: tuple[object, ...]


@dataclass(eq=False, repr=False, slots=True)
class _WriteBinding:
    envelope: EnvelopeBackend
    target: _Target | None
    count: int = 0


@dataclass(frozen=True, repr=False, slots=True)
class _Prepared:
    binding: _WriteBinding
    value: _Value


def _unsafe_predicate(node: object) -> bool:
    if isinstance(node, (RawSQL, ExtraWhere, Query)):
        return True
    if isinstance(node, WhereNode):
        return any(_unsafe_predicate(child) for child in node.children)
    if isinstance(node, BaseExpression):
        return any(_unsafe_predicate(child) for child in node.get_source_expressions())
    return False


def _immutable_literal(value: object) -> bool:
    kind = type(value)
    if kind in (datetime, time):
        zone = cast("datetime | time", value).tzinfo
        # An aware datetime can still carry mutable application-defined tzinfo.
        # Never retain custom offsets between validation and execution.
        return zone is None or type(zone) in (timezone, ZoneInfo)
    return value is None or kind in _LITERALS


def _freeze_where(where: WhereNode) -> WhereNode:
    """Copy proven SQL predicate nodes and parameters, not model metadata."""
    remaining = _MAX_STAGED_BYTES

    def freeze(value: Any, depth: int, output: models.Field | None = None) -> Any:
        nonlocal remaining
        remaining -= getsizeof(value)
        if remaining < 0 or depth > 64:
            raise ValueError(_QUERY_ERROR)
        kind = type(value)
        next_depth = depth + 1
        if _immutable_literal(value):
            return value
        if kind in (list, tuple, set, frozenset):
            return kind(freeze(item, next_depth, output) for item in value)
        if kind is dict and type(output) is models.JSONField and output.encoder is None:
            encoded = _encode_json(value, remaining)
            remaining -= len(encoded)
            return _decode_json(encoded)
        if kind is WhereNode:
            return WhereNode(
                [freeze(child, next_depth) for child in value.children],
                connector=value.connector,
                negated=value.negated,
            )
        if kind in (Col, NothingNode):
            return copy(value)
        if not kind.__module__.startswith("django.db.models."):
            raise ValueError(_QUERY_ERROR)
        if isinstance(value, Lookup):
            result = value.copy()
            result.lhs = freeze(value.lhs, next_depth)
            result.rhs = freeze(value.rhs, next_depth, result.lhs.output_field)
            return result
        if kind is models.Value:
            result = value.copy()
            result.value = freeze(value.value, next_depth, value._output_field_or_none)
            return result
        if isinstance(value, Transform):
            result = value.copy()
            result.set_source_expressions(
                [freeze(item, next_depth) for item in value.get_source_expressions()]
            )
            return result
        raise ValueError(_QUERY_ERROR)

    return cast(WhereNode, freeze(where, 0))


def _table_signature(meta: Any) -> tuple[object, ...]:
    pk = meta.pk
    return (meta.db_table, id(pk), type(pk), pk.name, pk.attname, pk.column)


def _scoped(
    queryset: models.QuerySet,
) -> tuple[models.QuerySet, BaseDatabaseWrapper, tuple[object, ...]]:
    if type(queryset) is not models.QuerySet:
        raise TypeError(_QUERY_ERROR)
    query = queryset.query
    model = queryset.model
    if (
        model is None
        or type(query) is not Query
        or queryset._fields is not None
        or queryset._iterable_class is not ModelIterable
        or query.is_sliced
        or query.combinator
        or query.distinct
        or query.annotations
        or query.group_by is not None
        or query.extra
        or query.extra_tables
        or query.extra_order_by
        # FilteredRelation attaches predicates to JOIN ON, not query.where.
        or query._filtered_relations
        or any(getattr(join, "filtered_relation", None) for join in query.alias_map.values())
        or query.select_for_update
        or query.where.contains_aggregate
        or query.where.contains_over_clause
        or _unsafe_predicate(query.where)
        or any(_unsafe_predicate(order) for order in query.order_by)
    ):
        raise ValueError(_QUERY_ERROR)
    meta = model._meta
    if meta.proxy or meta.parents or meta.is_composite_pk or type(meta.pk) not in _PK_FIELDS:
        raise ValueError(_QUERY_ERROR)
    table = _table_signature(meta)
    # Django's Query.clone() shares lookup operands, such as a caller's JSON
    # containment dict. Freeze before invoking even the write router or a
    # resolver. Model Fields stay shared and are checked at the write boundary.
    scoped = queryset._chain()
    scoped.query.where = _freeze_where(query.where)
    if any(type(join) not in (BaseTable, Join) for join in query.alias_map.values()):
        raise ValueError(_QUERY_ERROR)
    scoped.query.alias_map = {alias: copy(join) for alias, join in query.alias_map.items()}
    # PostgreSQL UPDATE does not order rows. Do not retain caller expressions
    # in compiler ordering or in its generated WHERE subselect.
    scoped.query.clear_ordering(force=True)
    # Pin once without consulting db_for_read, or changing the caller's queryset.
    alias = scoped._db or router.db_for_write(model, **scoped._hints)
    connection = connections[alias]
    if connection.settings_dict["ENGINE"] != _ENGINE:
        raise ConfigurationError("DCF bulk_update requires the opt-in PostgreSQL engine.")
    from .db.backends.postgresql.base import DatabaseWrapper

    if type(connection) is not DatabaseWrapper:
        raise ConfigurationError("DCF bulk_update requires the opt-in PostgreSQL engine.")
    return scoped.using(alias), connection, table


def _signature(field: models.Field) -> tuple[object, ...]:
    identity = (type(field), field.model, field.name, field.attname, field.column, field.null)
    if isinstance(field, _EncryptedField):
        field._check_configuration()
        if (
            type(field) not in _BUILTIN_FIELDS
            or getattr(field.get_db_prep_save, "__self__", None) is not field
            or getattr(field.pre_save, "__self__", None) is not field
            or getattr(field.get_db_prep_save, "__func__", None)
            is not _EncryptedField.get_db_prep_save
            or getattr(field.pre_save, "__func__", None) is not _EncryptedField.pre_save
        ):
            raise TypeError("DCF bulk_update supports only built-in encrypted field preparation.")
        return (
            *identity,
            field.policy,
            field.purpose,
            field.max_length,
            getattr(field, "blind_index", None),
            getattr(field, "max_digits", None),
            getattr(field, "decimal_places", None),
        )
    return identity


def _columns(model: type[models.Model], fields: Iterable[str]) -> tuple[_Column, ...]:
    if isinstance(fields, (str, bytes)):
        raise TypeError("DCF bulk_update requires an iterable of field names.")
    meta = cast("Any", model)._meta
    local = meta.local_concrete_fields
    # Refuse ambiguous aliases (including another plain field sharing a DCF column).
    if len({field.column for field in local}) != len(local):
        raise ValueError(_QUERY_ERROR)
    names = tuple(islice(fields, len(local) + 1))
    if not names or len(names) > len(local) or any(type(name) is not str for name in names):
        raise ValueError("Invalid DCF bulk_update fields.")
    columns: list[_Column] = []
    seen: set[str] = set()
    for name in names:
        try:
            field = cast(models.Field, meta.get_field(name))
        except FieldDoesNotExist:
            field = None
        if (
            field is None
            or field not in local
            or field.model is not model
            or not field.concrete
            or field.primary_key
            or field.generated
            or field.remote_field is not None
            or field.column in seen
        ):
            raise ValueError("DCF bulk_update requires distinct, non-key local scalar fields.")
        seen.add(field.column)
        columns.append(_Column(field, isinstance(field, _EncryptedField), _signature(field)))
    if not any(column.encrypted for column in columns):
        raise ValueError("Use Django bulk_update when there are no encrypted fields.")
    return tuple(columns)


def _expression(value: object) -> bool:
    return hasattr(value, "resolve_expression") or hasattr(value, "as_sql")


def _plain_literal(field: models.Field, value: object, remaining: int) -> tuple[object, int]:
    # Ordinary Django JSON needs a snapshot too; do not retain the caller's
    # mutable dictionaries while a Vault request can run on another thread.
    if value is None and not field.null:
        raise ValueError(_VALUE_ERROR)
    if type(value) in (dict, list):
        if type(field) is not models.JSONField or field.encoder is not None:
            raise TypeError(_VALUE_ERROR)
        encoded = _encode_json(value, remaining)
        value = _decode_json(encoded)
        size = len(encoded)
    elif _immutable_literal(value):
        size = getsizeof(value)
    else:
        raise TypeError(_VALUE_ERROR)
    # Validate ordinary built-in field conversions before any encrypted
    # dispatch. Django still owns SQL adaptation and database constraints.
    try:
        is_literal = not _expression(field.get_prep_value(value))
    except Exception:  # noqa: BLE001 - custom conversion failures may contain input
        is_literal = False
    if not is_literal:
        raise ValueError(_VALUE_ERROR)
    return value, size


def _snapshot(
    model: type[models.Model],
    objs: tuple[models.Model, ...],
    columns: tuple[_Column, ...],
) -> tuple[list[object], list[list[object]]]:
    pks: list[object] = []
    rows: list[list[object]] = []
    remaining = _MAX_STAGED_BYTES
    pk_field = cast("Any", model)._meta.pk
    bindings: dict[int, _WriteBinding] = {}
    for obj in objs:
        if type(obj) is not model or not obj._is_pk_set():
            raise ValueError("DCF bulk_update objects must be of the target model and have a PK.")
        if type(obj.pk) not in (int, str, UUID):
            raise TypeError(_VALUE_ERROR)
        try:
            pk = pk_field.get_prep_value(obj.pk)
        except (TypeError, ValueError, OverflowError, ValidationError):
            pk = None
        if type(pk) not in (int, str, UUID):
            raise ValueError("Invalid DCF bulk_update primary key.")
        pks.append(pk)
        remaining -= getsizeof(pk)
        row: list[object] = []
        for col_index, column in enumerate(columns):
            field = column.field
            if field.attname not in obj.__dict__:
                raise ValueError("DCF bulk_update requires loaded values or explicit assignments.")
            value = obj.__dict__[field.attname]
            if not column.encrypted:
                item, size = _plain_literal(field, value, remaining)
            else:
                encrypted = cast("_EncryptedField[Any]", field)
                if value is None:
                    item, size = encrypted.get_prep_value(None), 0
                else:
                    plaintext = encrypted._prepare_plaintext(value)
                    binding = bindings.get(col_index)
                    if binding is None or binding.count == _MAX_ITEMS:
                        envelope = _resolve_envelope(encrypted.policy, encrypted.purpose)
                        envelope._check_policy()
                        binding = bindings[col_index] = _WriteBinding(
                            envelope, insert_target(envelope)
                        )
                    binding.count += 1
                    frozen = prepare_insert_value(
                        encrypted, plaintext, _FieldWrite(encrypted, value), binding.envelope
                    )
                    item = _Prepared(binding, frozen)
                    size = len(frozen.prefix) + len(frozen.data)
            remaining -= size
            if remaining < 0:
                raise ValueError(_STAGE_ERROR)
            row.append(item)
        rows.append(row)
    return pks, rows


def _policy_snapshot() -> tuple[_Policy, object, object]:
    try:
        resolve = getattr(settings, "DCF_FIELD_ENVELOPE_RESOLVER", None)
        blind = getattr(settings, "DCF_FIELD_BLIND_INDEX_RESOLVER", None)
    except Exception:  # noqa: BLE001,S110 - custom setting failures may contain secrets
        pass
    else:
        return resolve_pqc_policy(), resolve, blind
    raise ConfigurationError(_SETTINGS_ERROR)


def _verify_bindings(
    columns: tuple[_Column, ...],
    connection: BaseDatabaseWrapper,
    pk: models.Field,
    table: tuple[object, ...],
    snapshot: tuple[_Policy, object, object],
) -> None:
    if connection.queries_logged:
        raise ConfigurationError("DCF bulk_update requires Django SQL debug logging disabled.")
    policy, resolve, blind = _policy_snapshot()
    if policy != snapshot[0] or resolve is not snapshot[1] or blind is not snapshot[2]:
        raise ConfigurationError(_SETTINGS_ERROR)
    meta = cast("Any", pk.model)._meta
    if (
        connections[connection.alias] is not connection
        or connection.settings_dict["ENGINE"] != _ENGINE
        or meta.pk is not pk
        or _table_signature(meta) != table
        or any(
            meta.get_field(column.field.name) is not column.field
            or column.signature != _signature(column.field)
            or (column.encrypted and column.field.db_type(connection) != "bytea")
            for column in columns
        )
    ):
        raise ConfigurationError("DCF bulk_update field or database binding changed.")


def _seal(
    rows: list[list[object]], columns: tuple[_Column, ...], verify: Callable[[], None]
) -> None:
    remaining = _MAX_STAGED_BYTES

    def store(position: tuple[int, int], token: bytes) -> None:
        nonlocal remaining
        remaining -= len(token)
        if remaining < 0:
            raise ValueError(_STAGE_ERROR)
        row_index, column_index = position
        rows[row_index][column_index] = token

    def groups():
        for index, column in enumerate(columns):
            if not column.encrypted:
                continue
            field = cast("_EncryptedField[Any]", column.field)
            entries = (
                (row_index, value)
                for row_index, row in enumerate(rows)
                if isinstance(value := row[index], _Prepared)
            )
            # Bound a resolver binding by its non-NULL cells, not by physical
            # row number. Keep those original field groups intact and let the
            # shared planner merge only compatible native groups.
            for binding, group in groupby(entries, key=lambda entry: entry[1].binding):
                values = (((row_index, index), entry.value) for row_index, entry in group)
                if binding.target is not None:
                    yield from insert_groups(field, binding.envelope, values)
                else:
                    for position, value in values:
                        verify()
                        token = binding.envelope.encrypt(value.data)
                        store(
                            position, field._finish_storage(value.prefix, token, binding.envelope)
                        )

    for position, token in encrypt_across_groups(groups(), before_dispatch=verify):
        store(position, token)


def _server_side_binding(connection: BaseDatabaseWrapper) -> bool:
    options = connection.settings_dict["OPTIONS"]
    # Explicit custom cursor factories can also choose protocol-bound parameters.
    return options.get("server_side_binding") is True or options.get("cursor_factory") is not None


def _check_bind_limit(
    queryset: models.QuerySet,
    connection: BaseDatabaseWrapper,
    columns: tuple[_Column, ...],
    rows: int,
) -> None:
    # Django emits one PK and one literal bind per CASE arm, and at most one
    # additional PK bind per object in the WHERE IN predicate. An ordinary
    # PostgreSQL field's custom placeholder hook could synthesize extra binds.
    if any(
        not column.encrypted
        and type(column.field) is not models.BinaryField
        and (
            hasattr(column.field, "get_placeholder_sql") or hasattr(column.field, "get_placeholder")
        )
        for column in columns
    ):
        raise ValueError(
            "DCF bulk_update server-side binding requires standard value placeholders."
        )
    # Compile a PK-only projection of the frozen scope without executing it.
    # This includes parameters in ordinary relation joins as well as WHERE.
    scope = queryset.values_list("pk", flat=True).query
    try:
        _, params = scope.get_compiler(connection=connection).as_sql()
    except (EmptyResultSet, FullResultSet):
        params = ()
    if len(params) + rows * (2 * len(columns) + 1) > _MAX_BIND_PARAMS:
        raise ValueError("DCF bulk_update SQL parameter limit exceeded; use a smaller batch_size.")


def _store(
    queryset: models.QuerySet,
    connection: BaseDatabaseWrapper,
    pks: list[object],
    rows: list[list[object]],
    columns: tuple[_Column, ...],
    size: int,
    verify: Callable[[], None],
) -> int:
    storage = []
    for column in columns:
        field = column.field
        if column.encrypted:
            # This private adapter is not model metadata. It is never passed
            # to public QuerySet.update or made to accept caller ciphertext.
            adapter = models.BinaryField(db_column=field.column)
            adapter.set_attributes_from_name(field.name)
            adapter.model = field.model
            storage.append(adapter)
        else:
            storage.append(field)
    affected = 0
    with transaction.atomic(using=connection.alias, savepoint=False):
        for start in range(0, len(rows), size):
            subset_pks = pks[start : start + size]
            subset_rows = rows[start : start + size]
            updates = []
            for index, field in enumerate(storage):
                case = models.Case(
                    *(
                        models.When(pk=pk, then=models.Value(row[index], output_field=field))
                        for pk, row in zip(subset_pks, subset_rows, strict=True)
                    ),
                    output_field=field,
                )
                expression = (
                    Cast(case, output_field=field)
                    if connection.features.requires_casted_case_in_updates
                    else case
                )
                updates.append((field, None, expression))
            verify()
            affected += queryset.filter(pk__in=subset_pks)._update(updates)
    return affected


def bulk_update_encrypted(
    queryset: models.QuerySet,
    objs: Iterable[models.Model],
    fields: Iterable[str],
    *,
    batch_size: int | None = None,
) -> int:
    """Encrypt loaded literal model values and update a scoped queryset atomically.

    Use this helper rather than ordinary Django bulk_update() because arbitrary
    SQL CASE expressions are not admitted as encrypted writes. Objects must have
    loaded literal values for the selected fields. batch_size limits the SQL write
    batch; bounded encryption staging is separate. Return the number of updated
    rows. The helper does not read current field values, call save(), run field
    pre_save or model signals, or return ciphertext. It is not a compare-and-swap
    operation or an authorization check.
    """
    if batch_size is not None and (type(batch_size) is not int or batch_size <= 0):
        raise ValueError("Batch size must be a positive integer.")
    queryset, connection, table = _scoped(queryset)
    model = cast("type[models.Model]", queryset.model)
    pk = cast("Any", model)._meta.pk
    columns = _columns(model, fields)
    policy = _policy_snapshot()
    server_binding = _server_side_binding(connection)

    def verify() -> None:
        if _server_side_binding(connection) != server_binding:
            raise ConfigurationError(_SETTINGS_ERROR)
        _verify_bindings(columns, connection, pk, table, policy)

    verify()
    max_rows = _MAX_CELLS // len(columns)
    objects = tuple(islice(objs, max_rows + 1))
    if len(objects) > max_rows:
        raise ValueError(_STAGE_ERROR)
    if not objects:
        return 0
    verify()
    # Crypto windows and Django SQL batches solve different problems. A PK
    # duplicate later in a SQL batch must still lose to its first CASE arm.
    size = cast("Any", connection.ops).bulk_batch_size(
        [pk, pk, *(column.field for column in columns)],
        objects,
    )
    if batch_size is not None:
        size = min(size, batch_size)
    if server_binding:
        _check_bind_limit(queryset, connection, columns, min(size, len(objects)))
    verify()
    pks, rows = _snapshot(model, objects, columns)
    verify()
    _seal(rows, columns, verify)
    verify()
    try:
        return _store(queryset, connection, pks, rows, columns, size, verify)
    except DatabaseError as error:
        # The helper's atomic block has exited. PostgreSQL error detail can
        # include a failing row; don't retain the underlying exception chain.
        kind = type(error)
        failure = kind if kind in _DB_ERRORS else DatabaseError
    raise failure("DCF bulk_update database write failed.")


async def abulk_update_encrypted(
    queryset: models.QuerySet,
    objs: Iterable[models.Model],
    fields: Iterable[str],
    *,
    batch_size: int | None = None,
) -> int:
    """Execute bulk_update_encrypted() in Django's thread-sensitive worker with the same write semantics."""
    return await sync_to_async(bulk_update_encrypted, thread_sensitive=True)(
        queryset, objs, fields, batch_size=batch_size
    )
