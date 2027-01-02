"""Authenticate explicit PostgreSQL field scopes in a bounded read-only snapshot."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, replace
from time import monotonic, sleep
from typing import TYPE_CHECKING, Any, cast

from django.apps import apps
from django.db import DatabaseError, InterfaceError, models, transaction

from .._envelope_codec import EnvelopeSuite, RouteIdentity, split_envelope
from ..errors import BackendUnavailableError, ConfigurationError, InvalidCiphertextError
from ..fields import _resolve_envelope
from .models import JobState, MigrationDispatch, MigrationJob, MigrationLease
from .row import (
    MigrationStorageError,
    _authenticate,
    _field_signature,
    _fields,
    _no_debug_sql,
    _outside_transaction,
    _Policy,
    _prepare_pk,
    _quote,
    _read,
    _Storage,
    _Unavailable,
)
from .runner import _CURSOR_LIMIT, _db, _encode_cursor, _route_token

if TYPE_CHECKING:
    from django.db.backends.base.base import BaseDatabaseWrapper

    from .._envelope import EnvelopeBackend

_MAX_SCOPES = 64
_MAX_GROUPS = 4096
_SCOPE_ERROR = "Inventory requires distinct, registered local model fields."
_SNAPSHOT_ERROR = "Inventory requires an unchanged read-only PostgreSQL snapshot."


@dataclass(frozen=True, slots=True)
class InventoryScope:
    """Identify a registered local model and field by model label and field name."""

    model_label: str
    field_name: str

    def __post_init__(self) -> None:
        if (
            type(self.model_label) is not str
            or not 1 <= len(self.model_label) <= 255
            or self.model_label.count(".") != 1
            or type(self.field_name) is not str
            or not 1 <= len(self.field_name) <= 128
        ):
            raise ConfigurationError(_SCOPE_ERROR)


@dataclass(frozen=True, slots=True)
class InventoryLimits:
    """Bound the global inventory by page size, inspected rows, and paced starts.

    max_duration is a cooperative duration in seconds, not a provider timeout.
    """

    batch_size: int = 100
    max_rows: int = 5_000
    rate_limit: int = 20
    max_duration: int = 300

    def __post_init__(self) -> None:
        for value, maximum in (
            (self.batch_size, 1000),
            (self.max_rows, 1_000_000),
            (self.rate_limit, 100),
            (self.max_duration, 3600),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ConfigurationError("Invalid DCF inventory limits.")


@dataclass(frozen=True, slots=True)
class RouteCount:
    """Count authenticated values by logical route and observed native Vault and blind-index versions."""

    route: str
    vault_version: int | None
    blind_index_version: int | None
    count: int


@dataclass(frozen=True, slots=True)
class ScopeInventory:
    """Counts for one explicit field scope and its current active route.

    Null, invalid, unavailable, and unclassified values are distinct. stop_reason
    is None only when traversal exhausted this field in the snapshot.
    """

    scope: InventoryScope
    active_route: str
    inspected: int
    null_rows: int
    invalid_rows: int
    unavailable_rows: int
    unclassified_rows: int
    routes: tuple[RouteCount, ...]
    stop_reason: str | None  # None only when the scope really exhausted the snapshot.


@dataclass(frozen=True, slots=True)
class LedgerObservation:
    # None on InventoryReport means the optional ledger could not be inspected.
    """Observe unsettled jobs, errors, leases, and background reservations in the pinned optional ledger."""

    unsettled_jobs: bool
    unresolved_errors: bool
    live_lease: bool
    expired_lease: bool
    reserved_batches: bool
    scheduled_plans: bool


@dataclass(frozen=True, slots=True)
class InventoryReport:
    """Bounded authenticated inventory for one database alias.

    complete describes traversal of the supplied scopes, not validity of every
    value. unreadable_rows counts invalid and unavailable values. A None ledger
    means it could not be inspected, not that no maintenance work exists.
    """

    using: str
    scopes: tuple[ScopeInventory, ...]
    ledger: LedgerObservation | None
    complete: bool
    unreadable_rows: int


@dataclass(frozen=True, slots=True, repr=False)
class _Resolved:
    scope: InventoryScope
    model: type[models.Model]
    storage: _Storage
    pk_field: models.Field
    envelope: EnvelopeBackend

    def unchanged(self) -> bool:
        field, pk = _fields(self.model, self.scope.field_name)
        return (
            field is self.storage.field
            and pk is self.pk_field
            and _field_signature(field) == self.storage.signature
            and _quote(cast(Any, self.model)._meta.db_table) == self.storage.table
            and _quote(pk.column) == self.storage.pk_column
            and _quote(field.column) == self.storage.column
        )


def _resolve(scope: InventoryScope, db: BaseDatabaseWrapper) -> _Resolved:
    try:
        model = apps.get_model(scope.model_label)
    except LookupError:
        model = None
    if model is None:
        raise ConfigurationError(_SCOPE_ERROR)
    field, pk = _fields(model, scope.field_name)
    meta = cast(Any, model)._meta
    storage = _Storage(
        db,
        field,
        _field_signature(field),
        _quote(meta.db_table),
        _quote(field.column),
        _quote(pk.column),
        None,
    )
    # Application resolver callbacks run only before the snapshot. Refuse an
    # ambient/manual transaction left by a resolver, without committing it.
    envelope = _resolve_envelope(field.policy, field.purpose)
    _outside_transaction(db)
    _no_debug_sql(db)
    envelope._check_policy()
    return _Resolved(
        InventoryScope(meta.label_lower, scope.field_name), model, storage, pk, envelope
    )


_TIMEOUTS = {
    "statement_timeout": 5_000,
    "lock_timeout": 5_000,
    "idle_in_transaction_session_timeout": 30_000,
}


_TIMEOUT = re.compile(r"([0-9]{1,10})(ms|s|min|h|d)?")
_TIMEOUT_SCALE = {None: 1, "ms": 1, "s": 1000, "min": 60_000, "h": 3_600_000, "d": 86_400_000}


def _begin(db: BaseDatabaseWrapper, deadline: float) -> None:
    remaining_ms = max(1, math.ceil((deadline - monotonic()) * 1000))
    with db.cursor() as cursor:
        cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        # A query subject to RLS must fail, not return a silently filtered
        # inventory. This setting grants no role/permission bypass.
        cursor.execute("SET LOCAL row_security = off")
        for name, maximum in _TIMEOUTS.items():
            # SHOW (unlike SELECT current_setting/pg_settings) acquires no
            # snapshot. Read the actual session even with a transaction pool.
            cursor.execute(f"SHOW {name}")
            row = cursor.fetchone()
            setting = _TIMEOUT.fullmatch(row[0]) if row and type(row[0]) is str else None
            if setting is None:
                raise ConfigurationError(_SNAPSHOT_ERROR)
            upstream = int(setting[1]) * _TIMEOUT_SCALE[setting[2]]
            timeout = min(upstream or maximum, maximum, remaining_ms)
            cursor.execute(f"SET LOCAL {name} = '{timeout:d}ms'")


def _pin(db: BaseDatabaseWrapper, tables: set[str]) -> None:
    # Each table is an already validated/quoted identifier. Take ordinary
    # ACCESS SHARE relation locks, not row locks. Unlike DML, TRUNCATE and
    # table rewrites aren't MVCC safe: all locks must precede the snapshot.
    targets = ", ".join(f"ONLY {table}" for table in sorted(tables))
    with db.cursor() as cursor:
        cursor.execute(f"LOCK TABLE {targets} IN ACCESS SHARE MODE")


def _pin_optional_ledger(using: str, db: BaseDatabaseWrapper, tables: set[str]) -> bool:
    # SAVEPOINT/LOCK/RELEASE do not start a data snapshot. Failure to pin the
    # entire optional ledger is unknown, even if a later query might succeed.
    try:
        with transaction.atomic(using=using):
            _pin(db, tables)
    except (DatabaseError, InterfaceError):
        return False
    return True


def _check_snapshot(db: BaseDatabaseWrapper) -> None:
    _no_debug_sql(db)
    if not db.in_atomic_block or db.get_autocommit():
        raise ConfigurationError(_SNAPSHOT_ERROR)
    with db.cursor() as cursor:
        cursor.execute(
            "SELECT pg_catalog.current_setting('transaction_isolation'), "
            "pg_catalog.current_setting('transaction_read_only'), "
            "pg_catalog.current_setting('row_security')"
        )
        if cursor.fetchone() != ("repeatable read", "on", "off"):
            raise ConfigurationError(_SNAPSHOT_ERROR)


def _check_table(scope: _Resolved) -> None:
    storage = scope.storage
    _no_debug_sql(storage.db)
    with storage.db.cursor() as cursor:
        # The relation is already pinned. Refuse schemas where keyset
        # completeness cannot be established by the model's PK.
        cursor.execute(
            "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_class c "
            "JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid "
            "JOIN pg_catalog.pg_constraint p ON p.conrelid = c.oid "
            "WHERE c.oid = pg_catalog.to_regclass(%s) "
            "AND c.relkind = 'r' AND c.relpersistence = 'p' "
            "AND a.attname = %s AND NOT a.attisdropped "
            "AND p.contype = 'p' AND p.convalidated AND p.conkey = ARRAY[a.attnum] "
            "AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i "
            "WHERE i.inhparent = c.oid OR i.inhrelid = c.oid))",
            [storage.table, scope.pk_field.column],
        )
        if cursor.fetchone() != (True,):
            raise ConfigurationError(
                "Inventory requires a permanent ordinary table with its declared single-column PK."
            )


def _ledger(using: str, db: BaseDatabaseWrapper, tables: set[str]) -> LedgerObservation | None:
    try:
        # An absent/offline optional ledger is unknown, never evidence of
        # quiescence. Roll back only this read-only savepoint if access fails.
        with transaction.atomic(using=using):
            _no_debug_sql(db)
            with db.cursor() as cursor:
                cursor.execute(
                    "SELECT pg_catalog.transaction_timestamp(), count(*) "
                    "FROM pg_catalog.pg_class c WHERE c.relkind = 'r' "
                    "AND c.relpersistence = 'p' AND c.oid IN "
                    "(pg_catalog.to_regclass(%s), pg_catalog.to_regclass(%s), "
                    "pg_catalog.to_regclass(%s)) "
                    "AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i "
                    "WHERE i.inhparent = c.oid OR i.inhrelid = c.oid)",
                    sorted(tables),
                )
                row = cursor.fetchone()
            if row is None or row[1] != len(tables):
                return None
            as_of = row[0]
            jobs = MigrationJob.objects.using(using)
            leases = MigrationLease.objects.using(using).filter(token__isnull=False)
            dispatches = MigrationDispatch.objects.using(using)
            return LedgerObservation(
                unsettled_jobs=jobs.exclude(
                    state__in=(JobState.CANCELLED, JobState.SCAN_FINISHED)
                ).exists(),
                unresolved_errors=jobs.exclude(state=JobState.CANCELLED)
                .exclude(last_error="")
                .exists(),
                live_lease=leases.filter(expires_at__gt=as_of).exists(),
                expired_lease=leases.filter(expires_at__lte=as_of).exists(),
                reserved_batches=dispatches.filter(batch_start_scanned__isnull=False).exists(),
                scheduled_plans=dispatches.filter(next_dispatch_at__isnull=False).exists(),
            )
    except (DatabaseError, InterfaceError):
        return None


def _pks(scope: _Resolved, previous: object, limit: int) -> list[object]:
    storage = scope.storage
    _no_debug_sql(storage.db)
    column = storage.pk_column
    projection = (
        f"pg_catalog.substr({column}::text, 1, {_CURSOR_LIMIT + 1})"
        if type(scope.pk_field) in (models.CharField, models.TextField)
        else column
    )
    where = f" WHERE {column} > %s" if previous is not None else ""
    bindings = [previous, limit] if previous is not None else [limit]
    with storage.db.cursor() as cursor:
        cursor.execute(
            f"SELECT {projection} FROM {storage.table}{where} ORDER BY {column} LIMIT %s",
            bindings,
        )
        return [row[0] for row in cursor.fetchall()]


_Identity = tuple[RouteIdentity, int | None, int | None]


def _identity(scope: _Resolved, raw: bytes) -> _Identity:
    envelope = scope.envelope
    route, prefix, _ = _authenticate(scope.storage, envelope, raw)
    # Only after authentication: for an indexed field, the stored prefix was
    # compared to the authenticated inner copy. This does not recompute HMAC
    # equality or prove blind-index key material is available.
    # The four-byte version immediately precedes the 32-byte HMAC.
    blind_version = int.from_bytes(prefix[-36:-32], "big") if prefix else None
    if route.suite is not EnvelopeSuite.VAULT_TRANSIT:
        return route, None, blind_version
    from .._vault_pqc import ciphertext_version

    _, body = split_envelope(raw[len(prefix) :], max_token_bytes=envelope._limits.max_token_bytes)
    try:
        version = ciphertext_version(body)
    except BackendUnavailableError:
        pass
    else:
        return route, version, blind_version
    raise InvalidCiphertextError("Invalid Vault version in authenticated inventory data.")


@dataclass(slots=True)
class _Budget:
    limits: InventoryLimits
    deadline: float
    inspected: int = 0
    groups: int = 0
    next_start: float = 0

    def stop(self) -> str | None:
        if monotonic() >= self.deadline:
            return "deadline"
        if self.inspected >= self.limits.max_rows:
            return "row_limit"
        return None

    def pace(self) -> bool:
        now = monotonic()
        if max(now, self.next_start) >= self.deadline:
            return False
        if self.next_start > now:
            sleep(self.next_start - now)
        now = monotonic()
        self.next_start = now + 1 / self.limits.rate_limit
        return now < self.deadline


def _scan(scope: _Resolved, budget: _Budget) -> ScopeInventory:
    storage = scope.storage
    envelope = scope.envelope
    groups: dict[_Identity, int] = {}
    inspected = null_rows = invalid = unavailable = unclassified = 0
    reason = budget.stop()
    after = None
    if reason is None:
        _check_table(scope)
    while reason is None:
        cap = min(budget.limits.batch_size, budget.limits.max_rows - budget.inspected)
        # One bounded lookahead distinguishes exact completion from truncation.
        # It is never decrypted or reported as an inspected row.
        keys = _pks(scope, after, cap + 1)
        for key in keys[:cap]:
            if not budget.pace():
                reason = "deadline"
                break
            _encode_cursor(key)
            after = _prepare_pk(key, scope.pk_field, storage.db)
            raw = _read(replace(storage, pk=after), envelope._limits.max_token_bytes)
            if raw is _Unavailable.MISSING:
                raise MigrationStorageError()  # Incompatible SQL visibility or schema.
            inspected += 1
            budget.inspected += 1
            if raw is None and storage.field.null:
                null_rows += 1
            elif type(raw) is not bytes:
                invalid += 1
            else:
                try:
                    identity = _identity(scope, raw)
                except InvalidCiphertextError:
                    invalid += 1
                except BackendUnavailableError:
                    unavailable += 1
                    reason = "backend_unavailable"
                    break
                else:
                    if identity not in groups:
                        if budget.groups == _MAX_GROUPS:
                            unclassified += 1
                            reason = "aggregate_limit"
                            break
                        budget.groups += 1
                    groups[identity] = groups.get(identity, 0) + 1
        if reason is not None:
            break
        if monotonic() >= budget.deadline:
            reason = "deadline"
            break
        if len(keys) <= cap:
            break
        reason = budget.stop()
    routes = tuple(
        sorted(
            (RouteCount(_route_token(r), v, b, count) for (r, v, b), count in groups.items()),
            key=lambda row: (row.route, row.vault_version or 0, row.blind_index_version or 0),
        )
    )
    return ScopeInventory(
        scope.scope,
        _route_token(envelope._keyring.active),
        inspected,
        null_rows,
        invalid,
        unavailable,
        unclassified,
        routes,
        reason,
    )


def scan_inventory(
    using: str,
    scopes: tuple[InventoryScope, ...],
    *,
    limits: InventoryLimits = InventoryLimits(),
) -> InventoryReport:
    """Authenticate explicit field scopes in one bounded, read-only PostgreSQL snapshot.

    Return per-scope observations and optional ledger state. A complete report means
    traversal of these scopes at this snapshot; it can still contain unreadable
    values. Other aliases, legacy data, backups, and writes after the snapshot are
    not covered. This function does not retire keys or authorize retirement.
    """
    if (
        type(scopes) is not tuple
        or not 1 <= len(scopes) <= _MAX_SCOPES
        or any(type(scope) is not InventoryScope for scope in scopes)
        or type(limits) is not InventoryLimits
    ):
        raise ConfigurationError(_SCOPE_ERROR)
    budget = _Budget(limits, monotonic() + limits.max_duration)
    try:
        db = _db(using)
        policy = _Policy.read()
        resolved_list = []
        for scope in scopes:
            if monotonic() >= budget.deadline:
                raise ConfigurationError("Inventory deadline reached while resolving scopes.")
            resolved_list.append(_resolve(scope, db))
        resolved = tuple(resolved_list)
        columns = {(scope.storage.table, scope.storage.column) for scope in resolved}
        if len(columns) != len(resolved):
            raise ConfigurationError(_SCOPE_ERROR)
        selected = {table for table, _ in columns}
        ledger_tables = {
            _quote(cast(Any, model)._meta.db_table)
            for model in (MigrationDispatch, MigrationJob, MigrationLease)
        }
        if selected & ledger_tables:
            raise ConfigurationError(_SCOPE_ERROR)
        _outside_transaction(db)
        _no_debug_sql(db)
        with transaction.atomic(using=using, durable=True):
            _begin(db, budget.deadline)
            _pin(db, selected)
            ledger_pinned = _pin_optional_ledger(using, db, ledger_tables)
            _check_snapshot(db)
            ledger = _ledger(using, db, ledger_tables) if ledger_pinned else None
            results = tuple(_scan(scope, budget) for scope in resolved)
            _check_snapshot(db)
            if not policy.unchanged() or any(not scope.unchanged() for scope in resolved):
                raise ConfigurationError(_SNAPSHOT_ERROR)
    except (DatabaseError, InterfaceError):
        pass
    else:
        return InventoryReport(
            using,
            results,
            ledger,
            all(result.stop_reason is None for result in results),
            sum(result.invalid_rows + result.unavailable_rows for result in results),
        )
    raise MigrationStorageError()


__all__ = [
    "InventoryLimits",
    "InventoryReport",
    "InventoryScope",
    "LedgerObservation",
    "RouteCount",
    "ScopeInventory",
    "scan_inventory",
]
