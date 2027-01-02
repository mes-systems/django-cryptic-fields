"""Explicit logical-route migration for one PostgreSQL field value."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any, cast
from uuid import UUID

from django.conf import settings
from django.core.exceptions import FieldDoesNotExist, ValidationError
from django.db import (
    DatabaseError,
    InterfaceError,
    OperationalError,
    connections,
    models,
    transaction,
)
from django.utils.connection import ConnectionDoesNotExist

from .._blind_index import _PREFIX_BYTES
from .._envelope import EnvelopeBackend
from .._envelope_codec import RouteIdentity, split_envelope
from .._pqc_policy import InsecureFallbacks, resolve_pqc_policy
from ..errors import (
    BackendUnavailableError,
    ConfigurationError,
    CrypticFieldsError,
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
    _EncryptedStringField,
    _resolve_envelope,
)

if TYPE_CHECKING:
    from django.db.backends.base.base import BaseDatabaseWrapper


_ENCRYPTED_FIELDS = (
    EncryptedBinaryField,
    EncryptedCharField,
    EncryptedTextField,
    EncryptedEmailField,
    EncryptedURLField,
    EncryptedJSONField,
    EncryptedSmallIntegerField,
    EncryptedIntegerField,
    EncryptedBigIntegerField,
    EncryptedFloatField,
    EncryptedDecimalField,
)
_INTEGER_PK_FIELDS = (
    models.AutoField,
    models.SmallAutoField,
    models.BigAutoField,
    models.SmallIntegerField,
    models.IntegerField,
    models.BigIntegerField,
    models.PositiveSmallIntegerField,
    models.PositiveIntegerField,
    models.PositiveBigIntegerField,
)
_TEXT_PK_FIELDS = (models.CharField, models.TextField)
_PK_FIELDS = (*_INTEGER_PK_FIELDS, *_TEXT_PK_FIELDS, models.UUIDField)
_RETRYABLE_STATES = frozenset({"40001", "40P01", "55P03", "57014", "57P01", "57P02", "57P03"})
_UNSUPPORTED = "DCF maintenance requires a supported local encrypted field and scalar primary key."
_INVALID_STORAGE = "Invalid DCF encrypted value for migration."
_PK_BYTES_MAX = 16 * 1024


class RowOutcome(str, Enum):
    """One bounded inspection or committed row migration observation."""

    NEEDS_MIGRATION = "needs_migration"
    MIGRATED = "migrated"
    ALREADY_TARGET = "already_target"
    OTHER_ROUTE = "other_route"
    NULL = "null"
    MISSING = "missing"
    CONFLICT = "conflict"
    POLICY_CHANGED = "policy_changed"


class MigrationStorageError(CrypticFieldsError):
    """Sanitized database failure, without a SQL statement or bound values."""

    def __init__(self, *, retryable: bool = False) -> None:
        self.retryable = retryable
        super().__init__("DCF row migration storage operation failed.")


def _quote(name: str) -> str:
    # Django accepts explicitly prequoted schema-qualified table names. The
    # raw maintenance path only accepts ordinary unqualified identifiers.
    # Refuse truncation, qualification and alternate quoting instead of
    # reinterpreting their meaning or splicing them into a SQL statement.
    try:
        valid = (
            type(name) is str
            and 1 <= len(name.encode("utf-8")) <= 63
            and all(c not in name for c in ('"', ".", "\0"))
        )
    except UnicodeError:
        valid = False
    if not valid:
        raise ConfigurationError(_UNSUPPORTED)
    return f'"{name}"'


def _fields(
    model: type[models.Model], field_name: str
) -> tuple[_EncryptedField[Any], models.Field]:
    if not isinstance(model, type) or not issubclass(model, models.Model):
        raise ConfigurationError(_UNSUPPORTED)
    meta = cast(Any, model)._meta
    if meta.abstract or meta.proxy or meta.swapped or not meta.managed:
        raise ConfigurationError(_UNSUPPORTED)
    try:
        field = meta.get_field(field_name)
    except FieldDoesNotExist:
        field = None
    pk_field = meta.pk
    if (
        not isinstance(field, _EncryptedField)
        or type(field) not in _ENCRYPTED_FIELDS
        or field.name != field_name
        or not field.concrete
        or field.model is not model
        or pk_field is None
        or type(pk_field) not in _PK_FIELDS
        or not pk_field.concrete
        or pk_field.model is not model
    ):
        raise ConfigurationError(_UNSUPPORTED)
    field._check_configuration()
    for name in (meta.db_table, field.column, pk_field.column):
        _quote(name)
    return field, pk_field


@dataclass(frozen=True, slots=True, repr=False)
class RowMigration:
    """Explicit PostgreSQL scope and distinct logical envelope route identities.

    Construction only checks metadata. No database or resolver is accessed.
    A logical route identity must never be rebound to different key material.
    Native Vault version changes within one logical route are not supported.
    """

    model: type[models.Model]
    field_name: str
    using: str
    source: RouteIdentity
    target: RouteIdentity

    def __post_init__(self) -> None:
        if (
            type(self.field_name) is not str
            or not self.field_name
            or type(self.using) is not str
            or not self.using
            or type(self.source) is not RouteIdentity
            or type(self.target) is not RouteIdentity
            or self.source == self.target
        ):
            raise ConfigurationError("Invalid DCF row migration scope or routes.")
        _fields(self.model, self.field_name)


def _db_failure(exc: DatabaseError | InterfaceError) -> MigrationStorageError:
    cause = exc.__cause__
    # psycopg 3 exposes sqlstate; psycopg2 exposes pgcode. These fixed strings
    # are used only for classification, not reproduced in diagnostics.
    state = getattr(cause, "sqlstate", None) or getattr(cause, "pgcode", None)
    if type(state) is str:
        retryable = state in _RETRYABLE_STATES or state.startswith("08")
    else:
        retryable = isinstance(exc, (OperationalError, InterfaceError))
    return MigrationStorageError(retryable=retryable)


def _native_idle(connection: BaseDatabaseWrapper) -> bool:
    # Django's autocommit and atomic flags don't witness raw SQL BEGIN.
    # Inspect the actual PostgreSQL driver connection without issuing SQL (or
    # closing/committing a transaction owned by the caller). Unknown driver
    # status or a closed connection cannot establish the safety precondition.
    try:
        native = connection.connection
        driver = getattr(connection, "Database", None)
        if driver is None or native is None or native.closed:
            return False
        if driver.__name__ == "psycopg":
            return native.info.transaction_status is driver.pq.TransactionStatus.IDLE
        if driver.__name__ == "psycopg2":
            return native.get_transaction_status() == driver.extensions.TRANSACTION_STATUS_IDLE
    except Exception:  # noqa: BLE001 - unknown native state, not a driver diagnostic
        return False
    return False


def _outside_transaction(connection: BaseDatabaseWrapper) -> None:
    try:
        if (
            connection.in_atomic_block
            or not connection.get_autocommit()
            or not _native_idle(connection)
        ):
            raise ConfigurationError(
                "DCF row migration requires an idle PostgreSQL connection in autocommit."
            )
    except (DatabaseError, InterfaceError) as exc:
        error = _db_failure(exc)
    else:
        return
    raise error


def _connection(alias: str) -> BaseDatabaseWrapper:
    try:
        connection = connections[alias]
    except ConnectionDoesNotExist:
        connection = None
    if connection is None or connection.vendor != "postgresql":
        raise ConfigurationError(
            "DCF row migration requires an explicit PostgreSQL database alias."
        )
    # Django's debug wrapper formats parameter values in logs and in its
    # in-memory queries log. Do not send bindings through that wrapper.
    _no_debug_sql(connection)
    _outside_transaction(connection)
    return connection


def _no_debug_sql(connection: BaseDatabaseWrapper) -> None:
    if connection.queries_logged:
        raise ConfigurationError("DCF row migration requires Django SQL debug logging disabled.")


def _prepare_pk(pk: object, field: models.Field, connection: BaseDatabaseWrapper) -> object:
    kind = type(field)
    if kind in _INTEGER_PK_FIELDS and type(pk) is int and -(2**63) <= pk < 2**63:
        return field.get_db_prep_value(pk, connection)
    if type(pk) is str:
        # Bound the text sent to the driver and reject malformed Unicode
        # before the driver's encoder can attach the input to an error.
        try:
            valid = (
                len(pk) <= _PK_BYTES_MAX
                and "\0" not in pk
                and len(pk.encode("utf-8")) <= _PK_BYTES_MAX
            )
        except UnicodeError:
            valid = False
        if not valid:
            raise ConfigurationError("Invalid DCF row migration primary key.")
        if kind in _TEXT_PK_FIELDS:
            return field.get_db_prep_value(pk, connection)
    if kind is models.UUIDField and type(pk) in (str, UUID):
        try:
            return field.get_db_prep_value(pk, connection)
        except (ValueError, TypeError, ValidationError):
            pass
    raise ConfigurationError("Invalid DCF row migration primary key.")


def _field_signature(field: _EncryptedField[Any]) -> tuple[object, ...]:
    return (
        field.policy,
        field.purpose,
        field.null,
        field.max_length,
        field.blind_index if isinstance(field, _EncryptedStringField) else None,
        getattr(field, "max_digits", None),
        getattr(field, "decimal_places", None),
    )


@dataclass(frozen=True, slots=True, repr=False)
class _Storage:
    db: BaseDatabaseWrapper
    field: _EncryptedField[Any]
    signature: tuple[object, ...]
    table: str
    column: str
    pk_column: str
    pk: object

    def field_unchanged(self, spec: RowMigration) -> bool:
        try:
            field, pk_field = _fields(spec.model, spec.field_name)
            return (
                field is self.field
                and _field_signature(field) == self.signature
                and _quote(cast(Any, spec.model)._meta.db_table) == self.table
                and _quote(field.column) == self.column
                and _quote(pk_field.column) == self.pk_column
            )
        except ConfigurationError:
            return False


def _scope(
    spec: RowMigration,
) -> tuple[_EncryptedField[Any], models.Field, BaseDatabaseWrapper]:
    if type(spec) is not RowMigration:
        raise ConfigurationError("Invalid DCF row migration scope or routes.")
    field, pk_field = _fields(spec.model, spec.field_name)
    return field, pk_field, _connection(spec.using)


def _storage(spec: RowMigration, pk: object) -> _Storage:
    field, pk_field, connection = _scope(spec)
    return _Storage(
        connection,
        field,
        _field_signature(field),
        _quote(cast(Any, spec.model)._meta.db_table),
        _quote(field.column),
        _quote(pk_field.column),
        _prepare_pk(pk, pk_field, connection),
    )


class _Unavailable(Enum):
    MISSING = 0
    OVERSIZED = 1


_Raw = bytes | None | _Unavailable
_PQCPolicy = tuple[bool, frozenset[InsecureFallbacks]]


@dataclass(frozen=True, slots=True, repr=False)
class _Policy:
    resolver: object
    pqc: _PQCPolicy

    @classmethod
    def read(cls) -> _Policy:
        return cls(getattr(settings, "DCF_FIELD_ENVELOPE_RESOLVER", None), resolve_pqc_policy())

    def unchanged(self) -> bool:
        try:
            return (
                self.resolver is getattr(settings, "DCF_FIELD_ENVELOPE_RESOLVER", None)
                and self.pqc == resolve_pqc_policy()
            )
        except ConfigurationError:
            return False


def _read(storage: _Storage, limit: int, *, lock: bool = False) -> _Raw:
    # Limit what crosses the driver boundary, not just what we decrypt after a
    # potentially unbounded allocation. Preserve absence, SQL NULL and an
    # oversized non-NULL value as three distinct states.
    _no_debug_sql(storage.db)
    column = storage.column
    tail = " FOR UPDATE" if lock else ""
    sql = (
        f"SELECT CASE WHEN pg_catalog.octet_length({column}) <= %s THEN {column} END, "
        f"{column} IS NULL FROM {storage.table} WHERE {storage.pk_column} = %s LIMIT 2{tail}"
    )
    with storage.db.cursor() as cursor:
        cursor.execute(sql, [limit, storage.pk])
        rows = cursor.fetchall()
    if not rows:
        return _Unavailable.MISSING
    if len(rows) != 1:
        raise MigrationStorageError()
    value, null = rows[0]
    if value is None:
        return None if null is True else _Unavailable.OVERSIZED
    if type(value) is bytes and len(value) <= limit:
        return value
    if (
        type(value) is memoryview
        and value.ndim == 1
        and value.itemsize == 1
        and value.c_contiguous
        and value.nbytes <= limit
    ):
        return value.tobytes()
    raise MigrationStorageError()


def _write(storage: _Storage, replacement: bytes, limit: int) -> None:
    # Only called with the matching raw row locked in this transaction.
    _no_debug_sql(storage.db)
    sql = f"UPDATE {storage.table} SET {storage.column} = %s WHERE {storage.pk_column} = %s"
    with storage.db.cursor() as cursor:
        cursor.execute(sql, [replacement, storage.pk])
        if cursor.rowcount != 1:
            raise MigrationStorageError()
        # A PostgreSQL UPDATE count alone does not establish final storage:
        # BEFORE triggers can keep OLD bytes and immediate AFTER triggers can
        # rewrite them. Refuse deferred user trigger paths too. The UPDATE's
        # relation lock excludes concurrent CREATE TRIGGER on affected tables.
        cursor.execute(
            "WITH RECURSIVE relations(oid) AS ("
            "SELECT pg_catalog.to_regclass(%s)::oid UNION "
            "SELECT child.inhrelid FROM pg_catalog.pg_inherits child "
            "JOIN relations parent ON child.inhparent = parent.oid"
            ") SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t "
            "JOIN relations r ON r.oid = t.tgrelid "
            "WHERE t.tgdeferrable AND NOT t.tgisinternal)",
            [storage.table],
        )
        if cursor.fetchone() != (False,):
            raise MigrationStorageError()
    # Read actual bounded storage (not UPDATE RETURNING, which cannot
    # establish the result of AFTER triggers). The existing row remains
    # locked, and no new provider work or ledger success occurs on mismatch.
    if _read(storage, limit) != replacement:
        raise MigrationStorageError()


def _bound_lock_wait(connection: BaseDatabaseWrapper) -> None:
    # This is PostgreSQL SET LOCAL via set_config(..., true). Keep a stricter
    # nonzero database/session policy rather than accidentally extending it.
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT pg_catalog.set_config('lock_timeout', "
            "(CASE WHEN setting::integer BETWEEN 1 AND 5000 "
            "THEN setting ELSE '5000' END) || 'ms', true) "
            "FROM pg_catalog.pg_settings WHERE name = 'lock_timeout'"
        )


def _policy_current(
    spec: RowMigration, storage: _Storage, envelope: EnvelopeBackend, policy: _Policy
) -> bool:
    # Resolve before locking: the application's resolver may perform network
    # work. Compare immutable logical route/configuration identity rather
    # than provider object identity (a resolver can construct an equivalent
    # adapter on each call). Rebinding a logical route is unsupported.
    if not storage.field_unchanged(spec) or not policy.unchanged():
        return False
    try:
        current = _resolve_envelope(storage.field.policy, storage.field.purpose)
        current._check_policy()
    except ConfigurationError:
        return False
    return (
        current._keyring.active == spec.target
        and current._keyring.routes == envelope._keyring.routes
        and current._limits == envelope._limits
    )


def _crypto_failure(exc: Exception, *, reading: bool) -> CrypticFieldsError:
    # A provider or codec must never attach input, result or server details
    # to the new exception. Callers raise it outside the except clause.
    if isinstance(exc, RetryableTransportError):
        return RetryableTransportError("DCF migration cryptographic transport failed.")
    if isinstance(exc, BackendUnavailableError):
        return BackendUnavailableError("DCF migration cryptographic backend unavailable.")
    if isinstance(exc, (ValueError, TypeError)) and not reading:
        return ConfigurationError("DCF migration target cannot store this value.")
    if isinstance(exc, ConfigurationError):
        return ConfigurationError("DCF migration cryptographic configuration refused.")
    if isinstance(exc, (InvalidCiphertextError, ValueError, TypeError, ValidationError)):
        return InvalidCiphertextError(_INVALID_STORAGE)
    return CrypticFieldsError("DCF migration cryptographic operation failed.")


def _authenticate(
    storage: _Storage, envelope: EnvelopeBackend, raw: bytes
) -> tuple[RouteIdentity, bytes, bytes]:
    field = storage.field
    try:
        payload = field._decrypt_storage(raw, envelope)
        field._prepare_plaintext(field._decode_payload(payload))
        prefix = (
            raw[:_PREFIX_BYTES]
            if isinstance(field, _EncryptedStringField) and field.blind_index is not None
            else b""
        )
        # The outer identity is only considered after decrypt authenticated
        # the matching DCF inner identity, field policy and purpose.
        route, _ = split_envelope(
            raw[len(prefix) :], max_token_bytes=envelope._limits.max_token_bytes
        )
    except Exception as exc:  # noqa: BLE001 - never emit driver/backend/codec secrets
        error = _crypto_failure(exc, reading=True)
    else:
        return route, prefix, payload
    raise error


def _replace(spec: RowMigration, envelope: EnvelopeBackend, prefix: bytes, payload: bytes) -> bytes:
    try:
        token = envelope.encrypt(prefix + payload)
        limit = envelope._limits.max_token_bytes
        if len(prefix) + len(token) > limit:
            raise ValueError("DCF migration target token exceeds its configured limit.")
        route, _ = split_envelope(token, max_token_bytes=limit)
        if route != spec.target:
            raise ConfigurationError("DCF migration target route changed.")
    except Exception as exc:  # noqa: BLE001 - never emit provider input or output
        error = _crypto_failure(exc, reading=False)
    else:
        # Keep the existing authenticated blind prefix exactly. Encryption
        # route migration neither resolves nor rotates the blind-index key.
        return prefix + token
    raise error


@dataclass(frozen=True, slots=True, repr=False)
class _Prepared:
    expected: _Raw
    outcome: RowOutcome
    replacement: bytes | None = None


def _prepare(
    spec: RowMigration, storage: _Storage, envelope: EnvelopeBackend, *, replace: bool
) -> _Prepared:
    try:
        raw = _read(storage, envelope._limits.max_token_bytes)
    except (DatabaseError, InterfaceError) as exc:
        error = _db_failure(exc)
    else:
        if raw is _Unavailable.MISSING:
            return _Prepared(raw, RowOutcome.MISSING)
        if raw is _Unavailable.OVERSIZED:
            raise InvalidCiphertextError(_INVALID_STORAGE)
        if raw is None:
            if not storage.field.null:
                raise InvalidCiphertextError(_INVALID_STORAGE)
            return _Prepared(raw, RowOutcome.NULL)
        _outside_transaction(storage.db)
        route, prefix, payload = _authenticate(storage, envelope, raw)
        _outside_transaction(storage.db)
        if route == spec.target:
            return _Prepared(raw, RowOutcome.ALREADY_TARGET)
        if route != spec.source:
            return _Prepared(raw, RowOutcome.OTHER_ROUTE)
        if replace:
            replacement = _replace(spec, envelope, prefix, payload)
            _outside_transaction(storage.db)
            return _Prepared(raw, RowOutcome.MIGRATED, replacement)
        return _Prepared(raw, RowOutcome.NEEDS_MIGRATION)
    raise error


def _configured_envelope(
    spec: RowMigration, field: _EncryptedField[Any], connection: BaseDatabaseWrapper
) -> EnvelopeBackend:
    envelope = _resolve_envelope(field.policy, field.purpose)
    # A custom resolver may leave a raw or Django transaction active.
    _outside_transaction(connection)
    _no_debug_sql(connection)
    if envelope._keyring.active != spec.target or spec.source not in envelope._keyring.routes:
        raise ConfigurationError(
            "DCF migration routes do not match the configured writer and reader."
        )
    envelope._check_policy()
    return envelope


def _validate_spec(spec: RowMigration) -> None:
    """Check current field/connection/writer configuration without row I/O."""
    field, _, connection = _scope(spec)
    _configured_envelope(spec, field, connection)


def inspect_row(spec: RowMigration, pk: object) -> RowOutcome:
    """Authenticate and classify one raw value without locking or writing.

    Crypto reads can contact the configured provider. This observation is
    not a durability, inventory completeness or key-retirement proof.
    """
    storage = _storage(spec, pk)
    envelope = _configured_envelope(spec, storage.field, storage.db)
    return _prepare(spec, storage, envelope, replace=False).outcome


def migrate_row(spec: RowMigration, pk: object) -> RowOutcome:
    """Move one value to the exact active logical route without stale overwrite.

    Use an autocommit maintenance connection. The operation reads and
    prepares a replacement without a row lock; after locking it compares
    actual raw storage to the previous observation. A concurrent change is
    reported without committing a replacement. No batch, retry or key
    retirement is performed. Application-owned triggers must not defer
    changes to protected storage or primary keys from other tables.
    """
    return _migrate_row(spec, pk)


def _migrate_row(
    spec: RowMigration,
    pk: object,
    *,
    lock_job: Callable[[], None] | None = None,
    record: Callable[[RowOutcome], None] | None = None,
) -> RowOutcome:
    # Private hooks are reserved for the runner's same-database fencing and
    # ledger. Both are database-only, executed inside the same transaction:
    # job lock first, then data lock, then checkpoint. Hook exceptions abort.
    storage = _storage(spec, pk)
    policy = _Policy.read()
    envelope = _configured_envelope(spec, storage.field, storage.db)
    prepared = _prepare(spec, storage, envelope, replace=True)
    current = _policy_current(spec, storage, envelope, policy)
    _outside_transaction(storage.db)
    _no_debug_sql(storage.db)
    try:
        with transaction.atomic(using=spec.using, durable=True):
            _bound_lock_wait(storage.db)
            if lock_job is not None:
                lock_job()
            if not current or not policy.unchanged() or not storage.field_unchanged(spec):
                outcome = RowOutcome.POLICY_CHANGED
            else:
                locked = _read(storage, envelope._limits.max_token_bytes, lock=True)
                if not policy.unchanged() or not storage.field_unchanged(spec):
                    outcome = RowOutcome.POLICY_CHANGED
                elif locked is _Unavailable.MISSING:
                    outcome = RowOutcome.MISSING
                elif locked != prepared.expected:
                    outcome = RowOutcome.CONFLICT
                else:
                    outcome = prepared.outcome
                    if prepared.replacement is not None:
                        _write(storage, prepared.replacement, envelope._limits.max_token_bytes)
            if record is not None:
                record(outcome)
    except (DatabaseError, InterfaceError) as exc:
        error = _db_failure(exc)
    else:
        return outcome
    raise error


__all__ = ["MigrationStorageError", "RowMigration", "RowOutcome", "inspect_row", "migrate_row"]
