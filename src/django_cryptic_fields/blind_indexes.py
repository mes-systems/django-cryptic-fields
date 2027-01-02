"""Verify opt-in blinded text equality matches and rebuild indexes for individual rows."""

from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
from hmac import compare_digest
from typing import Any, cast

from django.core.exceptions import FieldDoesNotExist
from django.db import connections, models, router, transaction
from django.db.models.lookups import In
from django.db.models.query import ModelIterable
from django.db.models.sql.where import ExtraWhere, WhereNode

from ._blind_index import _PREFIX_BYTES, BlindIndexNormalization, _index_scope
from .errors import BlindIndexCandidateLimitError, ConfigurationError
from .fields import _EncryptedStringField, _FieldWrite, _require_storage, _resolve_blind_keyring

_MAX_CANDIDATES = 1024
_MAX_VERIFIED_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True, slots=True, repr=False)
class BlindIndexMatch:
    """Primary key and original decrypted value from one verified row snapshot."""

    pk: object
    value: str


class BlindIndexPrefix(models.Func):
    """Expression for a non-unique Django index over a blind-index-enabled text field.

    The prefix is unverified SQL metadata, not proof of equality or integrity.
    Use find_blind_matches() to obtain application-visible matches.
    """

    arity = 1
    function = "SUBSTR"
    # Literal bounds are part of the index's SQL shape, not user input. Index
    # DDL and queries render identically (no parameters for planner matching).
    template = f"%(function)s(%(expressions)s, 1, {_PREFIX_BYTES})"
    output_field = models.BinaryField()


def _get_field(
    model: type[models.Model], name: str
) -> tuple[_EncryptedStringField, BlindIndexNormalization]:
    if type(name) is not str:
        raise ConfigurationError("Expected a blind-indexed DCF text field.")
    try:
        field = cast(Any, model)._meta.get_field(name)
    except FieldDoesNotExist:
        field = None
    if (
        not isinstance(field, _EncryptedStringField)
        or field.name != name
        or field.blind_index is None
    ):
        raise ConfigurationError("Expected a blind-indexed DCF text field.")
    field._check_configuration()
    return field, field.blind_index


def _has_extra_where(node: object) -> bool:
    if isinstance(node, ExtraWhere):
        return True
    if isinstance(node, WhereNode):
        return any(_has_extra_where(child) for child in node.children)
    return False


def _scoped_model(queryset: models.QuerySet) -> type[models.Model]:
    if not isinstance(queryset, models.QuerySet):
        raise TypeError("DCF blind index search requires an ordinary row-filtered queryset.")
    query = queryset.query
    model = queryset.model
    # Adding a WHERE clause before a window rank, grouping, or distinct-on
    # operation can select rows outside the set authorized by that operation.
    # Accept only row-filter predicates whose selection semantics are preserved
    # by conjunction with another ordinary WHERE predicate. Never evaluate an
    # unsupported query or obtain its key material to decide whether it is safe.
    if (
        model is None
        or queryset._fields is not None
        or queryset._iterable_class is not ModelIterable
        or query.is_sliced
        or query.combinator
        or query.annotations
        or query.group_by is not None
        or query.distinct
        or query.distinct_fields
        or query.extra
        or query.extra_tables
        or query.extra_order_by
        or query.where.contains_aggregate
        or query.where.contains_over_clause
        or _has_extra_where(query.where)
        or query.select_for_update
    ):
        raise ValueError("DCF blind index search requires an ordinary row-filtered queryset.")
    return model


def find_blind_matches(
    queryset: models.QuerySet,
    field_name: str,
    value: str,
    *,
    max_candidates: int = 100,
) -> list[BlindIndexMatch]:
    """Return verified text equality matches from an already-authorized queryset.

    Supply an ordinary, row-filtered, unsliced model queryset and an opt-in blind
    index field. Return immutable primary-key/value snapshots from one statement,
    without model hooks. Verification raises BlindIndexCandidateLimitError if
    either max_candidates or the independent 16 MiB cumulative verified UTF-8
    budget is exceeded, including non-matches. Corrupt ciphertext also raises;
    no partial match list is returned.
    """
    if type(max_candidates) is not int or not 1 <= max_candidates <= _MAX_CANDIDATES:
        raise ValueError("Invalid DCF blind index candidate limit.")
    model = _scoped_model(queryset)
    field, mode = _get_field(model, field_name)
    alias = queryset.db
    _require_storage(connections[alias])
    normalized = field._blind_input(value, mode)
    keyring = _resolve_blind_keyring(field.policy, field.purpose)
    prefixes = keyring._candidates(_index_scope(field.policy, field.purpose), mode, normalized)
    # Pin the selected database and fetch the exact compiler-decrypted field in
    # the same statement as the predicate. Model.from_db(), descriptors and a
    # second query must not replace the original value we verify.
    candidates = (
        queryset.using(alias)
        .filter(In(BlindIndexPrefix(field_name), prefixes))
        .prefetch_related(None)
        .values_list("pk", field_name)[: max_candidates + 1]
    )
    matches: list[BlindIndexMatch] = []
    remaining = _MAX_VERIFIED_BYTES
    # Bound cumulative plaintext (including non-matches) as well as row count.
    # Never present a truncated result as complete. Close a PostgreSQL cursor
    # if verification aborts before the end of the stream.
    with closing(candidates.iterator(chunk_size=1)) as rows:
        for count, (pk, original) in enumerate(rows, start=1):
            if count > max_candidates:
                raise BlindIndexCandidateLimitError("DCF blind index candidate limit exceeded.")
            candidate = field._blind_input(original, mode)
            remaining -= len(candidate)
            if remaining < 0:
                raise BlindIndexCandidateLimitError(
                    "DCF blind index verification byte limit exceeded."
                )
            if compare_digest(normalized, candidate):
                matches.append(BlindIndexMatch(pk, original))
    return matches


def rebuild_blind_index(
    model: type[models.Model], field_name: str, pk: Any, *, using: str | None = None
) -> bool:
    """Rebuild one PostgreSQL field's active blind index and fresh ciphertext under a row lock.

    This administrative operation accepts a trusted primary key; it does not check
    authorization. Return True if storage changes, or False for SQL NULL or an
    already current index. Raise for a missing row, incompatible storage, or a
    read/write failure.
    """
    field, mode = _get_field(model, field_name)
    alias = using if using is not None else router.db_for_write(model)
    connection = connections[alias]
    if connection.vendor != "postgresql" or field.model is not model:
        raise ConfigurationError("DCF blind index rebuild requires a local PostgreSQL field.")
    if pk is None:
        raise ValueError("DCF blind index rebuild requires a primary key.")

    queryset = models.QuerySet(model, using=alias).filter(pk=pk)
    with transaction.atomic(using=alias):
        value, prefix = (
            queryset.select_for_update().values_list(field_name, BlindIndexPrefix(field_name)).get()
        )
        if value is None:
            return False
        keyring = _resolve_blind_keyring(field.policy, field.purpose)
        current = keyring._current(
            _index_scope(field.policy, field.purpose), mode, field._blind_input(value, mode)
        )
        if compare_digest(current, prefix):
            return False
        # No model save override or signal can change the captured value. The
        # compiler accepts only this private, field-bound plaintext wrapper.
        changed = queryset.update(**{field.attname: _FieldWrite(field, value, keyring)})
        if changed != 1:
            raise model.DoesNotExist("DCF blind index row could not be rebuilt.")
        return True


__all__ = ["BlindIndexMatch", "BlindIndexPrefix", "find_blind_matches", "rebuild_blind_index"]
