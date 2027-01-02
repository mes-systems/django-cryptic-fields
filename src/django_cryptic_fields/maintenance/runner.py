"""Run bounded PostgreSQL route migrations with durable checkpoints.

Jobs, the singleton execution lease, and target rows share one database.
The lease prevents an expired or superseded runner from committing. Each
successful row replacement and its checkpoint commit together. Scan completion
is not inventory completeness or permission to retire a key.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from random import uniform
from time import monotonic, sleep
from typing import TYPE_CHECKING, Any, cast
from uuid import UUID, uuid4

from django.apps import apps
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured, ObjectDoesNotExist, ValidationError
from django.db import DatabaseError, connections, models, transaction
from django.db.models.functions import Cast, Substr
from django.utils.connection import ConnectionDoesNotExist

from .._envelope_codec import EnvelopeSuite, RouteIdentity
from ..errors import (
    BackendUnavailableError,
    BatchFailureReason,
    BatchOperationError,
    ConfigurationError,
    InvalidCiphertextError,
    RetryableTransportError,
)
from ._window import Window
from .models import (
    DispatchExecutor,
    JobError,
    JobState,
    MigrationDispatch,
    MigrationJob,
    MigrationLease,
)
from .row import (
    MigrationStorageError,
    RowMigration,
    RowOutcome,
    _bound_lock_wait,
    _BoundScope,
    _commit_prepared,
    _DispatchDeferred,
    _migrate_row,
    _outside_transaction,
    _ScopeChanged,
    _validate_spec,
    inspect_row,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from django.db.backends.base.base import BaseDatabaseWrapper

    from .._envelope import EnvelopeBackend
    from ._window import PreparedRow

_LEASE_TTL = timedelta(minutes=2)
_MAX_ATTEMPTS = 3
# Give a native group a short chance to collect paced permits; at low
# rates, a singleton runs rather than filling the full bounded window.
_WINDOW_GATHER_SECONDS = 0.5
# A short valid cooperative slice should spend its remaining time on a
# scalar row, not on collecting permits for work it may never dispatch.
_WINDOW_MIN_SLICE_SECONDS = 2.0
_CURSOR_LIMIT = 1024
_ROUTE_PATTERN = re.compile(r"([a-z0-9_]{1,32}):([A-Za-z][A-Za-z0-9._-]{0,62}):([1-9][0-9]{0,9})")
_COUNTERS = {
    RowOutcome.MIGRATED: "migrated",
    RowOutcome.ALREADY_TARGET: "already_target",
    RowOutcome.OTHER_ROUTE: "other_route",
    RowOutcome.NULL: "null_rows",
    RowOutcome.MISSING: "missing",
}


class MigrationRunnerError(ConfigurationError):
    """Sanitized operator or durable runner state error."""


class _LeaseLost(Exception):
    pass


class _InvalidCursor(MigrationRunnerError):
    pass


@dataclass(frozen=True, slots=True)
class RunLimits:
    """Bound a synchronous scan by page size, row reservation rate, and duration.

    rate_limit is reservations per second, not a hard provider request-start cap.
    max_duration is a cooperative budget in seconds, not a provider timeout or
    cancellation of an in-flight call.
    """

    batch_size: int = 100
    rate_limit: int = 20
    max_duration: int = 1800

    def __post_init__(self) -> None:
        for value, maximum in (
            (self.batch_size, 1000),
            (self.rate_limit, 100),
            (self.max_duration, 3600),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise MigrationRunnerError("Invalid migration run limits.")


@dataclass(frozen=True, slots=True)
class JobReport:
    """Persisted job state and cumulative counts of committed scan outcomes.

    scan_finished indicates that the scan reached the end of its selected field;
    it does not prove that the entire database or all writes are migrated.
    """

    job_id: UUID
    state: str
    last_error: str | None
    scanned: int
    migrated: int
    already_target: int
    other_route: int
    null_rows: int
    missing: int


@dataclass(frozen=True, slots=True)
class DryRunReport:
    """Authenticated counts from a bounded read-only sample.

    sample_limited indicates that the sample did not exhaust the selected rows.
    No durable job or inventory proof is created.
    """

    inspected: int
    needs_migration: int
    already_target: int
    other_route: int
    null_rows: int
    missing: int
    sample_limited: bool


@dataclass(frozen=True, slots=True, repr=False)
class _Claim:
    job_id: UUID
    token: UUID
    prefer_scalar: bool = False
    window_deadline: bool = False


def parse_route(value: str) -> RouteIdentity:
    """Parse an exact logical route in suite:key-id:version format; reject malformed input."""
    match = _ROUTE_PATTERN.fullmatch(value) if type(value) is str and len(value) <= 107 else None
    if match is not None:
        name, key_id, version = match.groups()
        suite = EnvelopeSuite.__members__.get(name.upper())
        if suite is not None:
            return RouteIdentity(suite, key_id, int(version))
    raise MigrationRunnerError("Expected route in suite:key-id:version format.")


def _route_token(route: RouteIdentity) -> str:
    return f"{route.suite.name.lower()}:{route.key_id}:{route.version}"


def _db(using: str) -> BaseDatabaseWrapper:
    if not settings.USE_TZ:
        raise MigrationRunnerError("Migration requires USE_TZ=True for its durable lease clock.")
    if type(using) is not str or not 1 <= len(using) <= 128:
        raise MigrationRunnerError("An explicit migration database alias is required.")
    try:
        connection = connections[using]
    except ConnectionDoesNotExist:
        raise MigrationRunnerError("Unknown migration database alias.") from None
    if connection.vendor != "postgresql":
        raise MigrationRunnerError("Migration requires PostgreSQL.")
    if connection.queries_logged:
        raise MigrationRunnerError("Disable SQL debug query capture before migration.")
    try:
        _outside_transaction(connection)
    except ConfigurationError:
        raise MigrationRunnerError(
            "Migration requires an idle PostgreSQL autocommit connection."
        ) from None
    return connection


def _scope(spec: RowMigration) -> models.Field:
    if type(spec) is not RowMigration:
        raise MigrationRunnerError("Invalid migration scope.")
    meta = cast(Any, spec.model)._meta
    # RowMigration validates field/PK compatibility; the durable runner also
    # needs a stable application-registry name after a process restart.
    try:
        registered = apps.get_model(meta.label_lower)
    except LookupError:
        registered = None
    if (
        registered is not spec.model
        or not 1 <= len(meta.label_lower) <= 255
        or not 1 <= len(spec.field_name) <= 128
    ):
        raise MigrationRunnerError("Migration requires a registered local model and field.")
    return cast(models.Field, meta.pk)


def make_spec(
    *, using: str, model_label: str, field_name: str, source: str, target: str
) -> RowMigration:
    """Resolve explicit model, field, database alias, and logical routes into a local migration scope."""
    _db(using)
    if (
        type(model_label) is not str
        or not 1 <= len(model_label) <= 255
        or model_label.count(".") != 1
        or type(field_name) is not str
        or not 1 <= len(field_name) <= 128
    ):
        raise MigrationRunnerError("Invalid migration model or field.")
    try:
        model = apps.get_model(model_label)
    except LookupError:
        raise MigrationRunnerError("Unknown migration model.") from None
    spec = RowMigration(model, field_name, using, parse_route(source), parse_route(target))
    _scope(spec)
    return spec


def _identity(spec: RowMigration) -> dict[str, str]:
    return {
        "database_alias": spec.using,
        "model_label": cast(Any, spec.model)._meta.label_lower,
        "field_name": spec.field_name,
        "source_route": _route_token(spec.source),
        "target_route": _route_token(spec.target),
    }


def _job_id(job_id: UUID) -> UUID:
    if type(job_id) is not UUID:
        raise MigrationRunnerError("Migration job ID must be a UUID.")
    return job_id


def _job(using: str, job_id: UUID, *, lock: bool = False) -> MigrationJob:
    query = MigrationJob.objects.using(using)
    try:
        return (query.select_for_update() if lock else query).get(
            pk=_job_id(job_id), database_alias=using
        )
    except ObjectDoesNotExist:
        raise MigrationRunnerError("Migration job not found on the selected database.") from None


def _report(job: MigrationJob) -> JobReport:
    try:
        state = JobState(job.state).value
        error = JobError(job.last_error).value if job.last_error else None
    except ValueError:
        raise MigrationRunnerError("Invalid durable migration job state.") from None
    return JobReport(
        job.id,
        state,
        error,
        job.scanned,
        job.migrated,
        job.already_target,
        job.other_route,
        job.null_rows,
        job.missing,
    )


def _create_or_find(spec: RowMigration, job_id: UUID | None, *, lock: bool = False) -> MigrationJob:
    identity = _identity(spec)
    job_id = uuid4() if job_id is None else _job_id(job_id)
    query = MigrationJob.objects.using(spec.using)
    # Do not publish application model-save signals for maintenance state.
    # PK uniqueness arbitrates concurrent idempotent creation.
    query.bulk_create([MigrationJob(id=job_id, **identity)], ignore_conflicts=True)
    job = _job(spec.using, job_id, lock=lock)
    if any(getattr(job, key) != value for key, value in identity.items()):
        raise MigrationRunnerError("Migration job ID is already bound to another scope or route.")
    return job


def create_job(spec: RowMigration, *, job_id: UUID | None = None) -> JobReport:
    """Create or identify a durable job for the exact specified scope and routes.

    Reusing a job ID with different scope or routes is rejected. Creating a job
    does not execute a migration.
    """
    _db(spec.using)
    _scope(spec)
    return _report(_create_or_find(spec, job_id))


def status(using: str, job_id: UUID) -> JobReport:
    """Return the persisted job state and counts for the selected database alias without starting a scan."""
    _db(using)
    return _report(_job(using, job_id))


def _locked_lease(using: str, *, timeout_bound: bool = False) -> MigrationLease:
    # All mutations lock the DB-local fence before the job, and then, if
    # needed, a single data row.
    if not timeout_bound:
        _bound_lock_wait(connections[using])
    try:
        return MigrationLease.objects.using(using).select_for_update().get(pk=1)
    except ObjectDoesNotExist:
        raise MigrationRunnerError("Initialize the DCF maintenance app on this database.") from None


def _db_now(using: str) -> datetime:
    # Evaluate after acquiring locks, not at transaction/statement start.
    with connections[using].cursor() as cursor:
        cursor.execute("SELECT pg_catalog.clock_timestamp()")
        return cast(datetime, cursor.fetchone()[0])


def _update_locked(
    instance: MigrationJob | MigrationLease | MigrationDispatch, using: str, **fields: object
) -> None:
    # DCF owns these ledger models. Never dispatch arbitrary application
    # pre_save/post_save receivers inside a fence or target-row transaction.
    count = type(instance).objects.using(using).filter(pk=instance.pk).update(**fields)
    if count != 1:
        raise MigrationRunnerError("Locked migration ledger row was not updated.")
    for name, value in fields.items():
        setattr(instance, name, value)


def _clear(lease: MigrationLease, using: str) -> None:
    _update_locked(lease, using, job_id=None, token=None, expires_at=None)


def _lease_live(lease: MigrationLease, now: datetime) -> bool:
    return lease.expires_at is not None and lease.expires_at > now


def _dispatch_reset(using: str, dispatch: MigrationDispatch, *, next_at: datetime | None) -> None:
    _update_locked(
        dispatch,
        using,
        batch_start_scanned=None,
        publication_id=None,
        attempts=0,
        next_dispatch_at=next_at,
    )


def _active_dispatch(using: str) -> models.QuerySet:
    return MigrationDispatch.objects.using(using).filter(next_dispatch_at__isnull=False)


def _dispatch_rate(using: str) -> int | None:
    return (
        _active_dispatch(using).order_by("rate_limit").values_list("rate_limit", flat=True).first()
    )


def _dispatch_capacity(using: str) -> int | None:
    return (
        _active_dispatch(using)
        .order_by("max_in_flight")
        .values_list("max_in_flight", flat=True)
        .first()
    )


def _occupied_dispatch_slots(using: str) -> int:
    return MigrationDispatch.objects.using(using).filter(batch_start_scanned__isnull=False).count()


def _control(
    using: str, job_id: UUID, state: JobState, *, executor: DispatchExecutor | None = None
) -> JobReport:
    _db(using)
    with transaction.atomic(using=using, durable=True):
        lease = _locked_lease(using)
        job = _job(using, job_id, lock=True)
        dispatch = MigrationDispatch.objects.using(using).filter(pk=job_id).first()
        if state == JobState.READY:
            if executor is None and dispatch is not None:
                raise MigrationRunnerError("Resume this job with background migration.")
            if executor is not None:
                if dispatch is None:
                    raise MigrationRunnerError(
                        "This job is not scheduled for background migration."
                    )
                if dispatch.executor != executor:
                    raise MigrationRunnerError(
                        "Resume this job with its existing background executor."
                    )
        if job.state in (JobState.CANCELLED, JobState.SCAN_FINISHED):
            if job.state == state:
                return _report(job)
            raise MigrationRunnerError("This migration job is terminal; create a new job.")
        if state == JobState.READY and job.state != JobState.PAUSED:
            return _report(job)
        if dispatch is not None:
            now = _db_now(using)
            draining = lease.job_id == job_id and _lease_live(lease, now)
            if state == JobState.READY:
                # Resume cannot add a stricter cap below outstanding work;
                # the operator can retry after those descriptors drain.
                if _occupied_dispatch_slots(using) > dispatch.max_in_flight:
                    raise MigrationRunnerError("Wait for existing background batches to drain.")
                if (
                    _lease_live(lease, now)
                    and not MigrationDispatch.objects.using(using).filter(pk=lease.job_id).exists()
                ):
                    raise MigrationRunnerError(
                        "Wait for the synchronous migration runner to drain."
                    )
                if draining:
                    # Preserve the occupied slot until the old holder leaves.
                    _update_locked(
                        dispatch, using, publication_id=None, attempts=0, next_dispatch_at=now
                    )
                else:
                    _dispatch_reset(using, dispatch, next_at=now)
            elif draining:
                # Keep the occupied slot while its holder runs, but invalidate
                # every earlier delivery and stop reconciliation.
                _update_locked(dispatch, using, publication_id=None, next_dispatch_at=None)
            else:
                _dispatch_reset(using, dispatch, next_at=None)
        # Stop commits by changing job state immediately, but retain the
        # active token until its holder drains or the lease expires. Releasing
        # it here would let another runner dispatch concurrent provider work
        # while the old holder was still returning from a provider call.
        # Resume sets READY, not RUNNING; that old token stays write-fenced.
        _update_locked(
            job,
            using,
            state=state,
            last_error="" if state == JobState.READY else job.last_error,
        )
        return _report(job)


def pause(using: str, job_id: UUID) -> JobReport:
    """Prevent further commits for the job without reverting previously committed rows.

    An already dispatched provider operation can finish. Retain the old lease
    until its holder drains or expires so another runner cannot acquire it early.
    """
    return _control(using, job_id, JobState.PAUSED)


def cancel(using: str, job_id: UUID) -> JobReport:
    """Stop further commits permanently; keep prior commits and do not interrupt already dispatched provider work."""
    return _control(using, job_id, JobState.CANCELLED)


def resume(using: str, job_id: UUID) -> JobReport:
    """Return a paused synchronous job to ready state at its durable checkpoint.

    The call does not run the job or release a still-live prior claim. Resume a
    scheduled background job through its existing executor instead.
    """
    return _control(using, job_id, JobState.READY)


def _claim_locked(
    using: str,
    lease: MigrationLease,
    job: MigrationJob,
    now: datetime,
    *,
    recover_without_progress: bool = False,
) -> _Claim:
    if _lease_live(lease, now):
        raise MigrationRunnerError("A runner already holds this database's migration lease.")
    if lease.job_id is not None and lease.job_id != job.id:
        # An expired runner cannot commit, including after this takeover.
        MigrationJob.objects.using(using).filter(
            pk=lease.job_id,
            database_alias=using,
            state=JobState.RUNNING,
        ).update(state=JobState.READY)
    # Preserve the non-terminal fallback across process restart, expired
    # claims and background publication generations without adding a queue or
    # replaying an uncertain native response.
    window_deadline = job.last_error == JobError.WINDOW_DEADLINE
    claim = _Claim(job.id, uuid4(), window_deadline or recover_without_progress, window_deadline)
    _update_locked(
        lease, using, job_id=claim.job_id, token=claim.token, expires_at=now + _LEASE_TTL
    )
    _update_locked(
        job,
        using,
        state=JobState.RUNNING,
        last_error=JobError.WINDOW_DEADLINE if claim.window_deadline else "",
    )
    return claim


def _claim(using: str, job_id: UUID) -> tuple[_Claim | None, JobReport]:
    with transaction.atomic(using=using, durable=True):
        lease = _locked_lease(using)
        job = _job(using, job_id, lock=True)
        if MigrationDispatch.objects.using(using).filter(pk=job_id).exists():
            raise MigrationRunnerError("This job is scheduled for background migration.")
        if job.state not in (JobState.READY, JobState.RUNNING):
            return None, _report(job)
        if _active_dispatch(using).exists():
            raise MigrationRunnerError("Pause background migrations before synchronous execution.")
        claim = _claim_locked(
            using,
            lease,
            job,
            _db_now(using),
            recover_without_progress=job.state == JobState.RUNNING,
        )
        return claim, _report(job)


def _verify_claim_values(
    claim: _Claim,
    now: datetime,
    job_id: UUID | None,
    token: UUID | None,
    expires_at: datetime | None,
    state: str,
) -> None:
    if (
        job_id != claim.job_id
        or token != claim.token
        or expires_at is None
        or expires_at <= now
        or state != JobState.RUNNING
    ):
        raise _LeaseLost


def _verify_claim(lease: MigrationLease, job: MigrationJob, claim: _Claim, now: datetime) -> None:
    _verify_claim_values(claim, now, lease.job_id, lease.token, lease.expires_at, job.state)


def _lock_claim(
    using: str, claim: _Claim, *, timeout_bound: bool = False
) -> tuple[MigrationLease, MigrationJob, datetime]:
    lease = _locked_lease(using, timeout_bound=timeout_bound)
    job = _job(using, claim.job_id, lock=True)
    now = _db_now(using)
    _verify_claim(lease, job, claim, now)
    return lease, job, now


def _finish(
    using: str,
    claim: _Claim,
    state: JobState,
    error: JobError | None = None,
    record: Callable[[MigrationJob], None] | None = None,
) -> JobReport:
    # Resolution or crypto failures can leave a caller-owned transaction.
    # Never report a durable finish when our ledger update would be nested.
    # Do not attempt to clean up that transaction: leave the persisted lease
    # for recovery after the caller restores an idle connection.
    _db(using)
    with transaction.atomic(using=using, durable=True):
        lease = _locked_lease(using)
        job = _job(using, claim.job_id, lock=True)
        if (
            lease.job_id == claim.job_id
            and lease.token == claim.token
            and (record is None or _lease_live(lease, _db_now(using)))
        ):
            # Cancellation, pause and takeover fence this operator as well.
            if job.state == JobState.RUNNING:
                if state == JobState.SCAN_FINISHED:
                    _verify_claim(lease, job, claim, _db_now(using))
                _update_locked(
                    job, using, state=state, last_error="" if error is None else error.value
                )
            if record is not None:
                record(job)
            _clear(lease, using)
        return _report(job)


def _reserve(
    using: str, claim: _Claim, rate: int, deadline: float, *, background: bool = False
) -> bool:
    _db(using)
    while monotonic() < deadline:
        with transaction.atomic(using=using, durable=True):
            lease, _, now = _lock_claim(using, claim)
            if monotonic() >= deadline:
                return False
            remaining = (
                0.0 if lease.next_start_at is None else (lease.next_start_at - now).total_seconds()
            )
            if remaining <= 0:
                if background:
                    # One global, conservative reservation budget for all
                    # active job/backend/profile combinations in this DB.
                    shared_rate = _dispatch_rate(using)
                    if shared_rate is not None:
                        rate = min(rate, shared_rate)
                _update_locked(
                    lease,
                    using,
                    next_start_at=now + timedelta(microseconds=(1_000_000 + rate - 1) // rate),
                    expires_at=now + _LEASE_TTL,
                )
                return True
        # The DB-local rate reservation survives releasing or reclaiming a job.
        # Neither the lease nor a target row is locked during this sleep.
        if remaining >= deadline - monotonic():
            return False
        sleep(remaining)
    return False


def _encode_cursor(pk: object) -> str:
    if type(pk) in (str, int, UUID):
        value = str(pk)
        if len(value) <= _CURSOR_LIMIT and "\0" not in value:
            return value
    raise _InvalidCursor("Primary key cannot be represented by the bounded migration cursor.")


def _decode_cursor(field: models.Field, value: str) -> object:
    try:
        converted = field.to_python(value)
        if _encode_cursor(converted) == value:
            return converted
    except (ValueError, TypeError, ValidationError, _InvalidCursor):
        pass
    raise _InvalidCursor("Invalid migration checkpoint cursor.")


def _batch(spec: RowMigration, cursor: str | None, field: models.Field, limit: int) -> list[object]:
    _db(spec.using)
    query = models.QuerySet(model=spec.model, using=spec.using).order_by("pk")
    if cursor is not None:
        query = query.filter(pk__gt=_decode_cursor(field, cursor))
    if isinstance(field, (models.CharField, models.TextField)):
        # PostgreSQL may store arbitrarily long text PKs, e.g. a compressible
        # key or an out-of-sync varchar schema. Bound the fetched projection
        # while comparing and sorting by the real PK, and refuse truncation.
        bounded_pk = Substr(Cast("pk", models.TextField()), 1, _CURSOR_LIMIT + 1)
        return list(query.values_list(bounded_pk, flat=True)[:limit])
    return list(query.values_list("pk", flat=True)[:limit])


def _check_checkpoint_values(
    spec: RowMigration,
    expected_cursor: str | None,
    actual_cursor: str | None,
    read_identity: Callable[[str], object],
) -> None:
    if actual_cursor != expected_cursor or any(
        read_identity(key) != value for key, value in _identity(spec).items()
    ):
        raise MigrationRunnerError("Migration scope or checkpoint changed during the scan.")


def _check_checkpoint(spec: RowMigration, job: MigrationJob, cursor: str | None) -> None:
    _check_checkpoint_values(spec, cursor, job.cursor, lambda key: getattr(job, key))


def _locked_dispatch_checkpoint(using: str, claim: _Claim) -> tuple[dict[str, str], str | None]:
    # The read-only dispatch gate needs neither mutable ORM ledger objects
    # nor a clock round trip. MATERIALIZED fences both locking subqueries.
    # The job LockRows must consume a lease row first (EXISTS), and the
    # outer projection samples the volatile clock only after both locks.
    # Keep timeout setup separate so it is in effect before either lock.
    """Read the claim and checkpoint under the lease and job row locks.

    Return the confirmed checkpoint and scope identity after sampling the database
    clock under both locks. Provider operations run outside this transaction.
    """
    connection = connections[using]
    quote = connection.ops.quote_name
    lease_table = quote(cast(Any, MigrationLease)._meta.db_table)
    job_table = quote(cast(Any, MigrationJob)._meta.db_table)
    _bound_lock_wait(connection)
    with connection.cursor() as cursor:
        cursor.execute(
            f"""
            WITH lease AS MATERIALIZED (
                SELECT job_id, token, expires_at
                FROM {lease_table} WHERE id = 1 FOR UPDATE
            ), job AS MATERIALIZED (
                SELECT id, state, cursor, database_alias, model_label,
                       field_name, source_route, target_route
                FROM {job_table}
                WHERE id = %s AND database_alias = %s
                  AND EXISTS (SELECT 1 FROM lease)
                FOR UPDATE
            )
            SELECT lease.job_id, lease.token, lease.expires_at,
                   job.id, job.state, job.cursor, job.database_alias,
                   job.model_label, job.field_name, job.source_route,
                   job.target_route, pg_catalog.clock_timestamp()
            FROM lease LEFT JOIN job ON TRUE
            """,
            [_job_id(claim.job_id), using],
        )
        row = cursor.fetchone()
    if row is None:
        raise MigrationRunnerError("Initialize the DCF maintenance app on this database.")
    (
        job_id,
        token,
        expires_at,
        selected_job,
        state,
        checkpoint,
        alias,
        model_label,
        field_name,
        source,
        target,
        now,
    ) = row
    if selected_job is None:
        raise MigrationRunnerError("Migration job not found on the selected database.")
    _verify_claim_values(claim, now, job_id, token, expires_at, state)
    return {
        "database_alias": alias,
        "model_label": model_label,
        "field_name": field_name,
        "source_route": source,
        "target_route": target,
    }, checkpoint


def _gate_dispatch(
    scope: _BoundScope,
    claim: _Claim,
    cursor: str | None,
    deadline: float,
    envelope: EnvelopeBackend,
    *,
    resolve: bool,
) -> bool:
    """Check scope, checkpoint, lease, and remaining time before a provider phase.

    A false result defers the operation. Refuse a changed scope or lost claim;
    never hold the ledger locks during provider I/O.
    """
    if monotonic() >= deadline:
        return False
    scope.check()
    if resolve:
        scope.resolve(envelope)
    using = scope.spec.using
    _db(using)
    with transaction.atomic(using=using, durable=True):
        identity, checkpoint = _locked_dispatch_checkpoint(using, claim)
        scope.check()
        _check_checkpoint_values(scope.spec, cursor, checkpoint, identity.__getitem__)
    # The resolver and lock wait are outside the provider operation. Never
    # start it after a known scope/settings change, lost claim or deadline.
    scope.check()
    return monotonic() < deadline


def _apply_row(
    spec: RowMigration,
    claim: _Claim,
    pk: object,
    cursor: str | None,
    scope: _BoundScope,
    envelope: EnvelopeBackend,
    deadline: float,
    *,
    prepared: PreparedRow | None = None,
) -> RowOutcome:
    next_cursor = _encode_cursor(pk)
    locked: tuple[MigrationLease, MigrationJob] | None = None
    recorded = False

    def lock_job() -> None:
        nonlocal locked
        # _commit_prepared has just set the transaction-local lock timeout,
        # before invoking this ledger callback and before taking any lock.
        lease, job, _ = _lock_claim(spec.using, claim, timeout_bound=True)
        scope.check()
        _check_checkpoint(spec, job, cursor)
        locked = (lease, job)

    def record(outcome: RowOutcome) -> None:
        nonlocal recorded
        if locked is None:
            raise MigrationRunnerError("Migration checkpoint requires a held lease.")
        lease, job = locked
        # The operator's pause cannot interleave with a held lease. Also
        # roll back data if the lease expired while waiting for the row lock.
        _verify_claim(lease, job, claim, _db_now(spec.using))
        counter = _COUNTERS.get(outcome)
        if counter is not None:
            _update_locked(
                job,
                spec.using,
                cursor=next_cursor,
                scanned=job.scanned + 1,
                **{counter: getattr(job, counter) + 1},
            )
            recorded = True

    scope.check()
    if prepared is None:

        def gate(current: EnvelopeBackend, encrypt: bool) -> bool:
            # The first phase immediately follows the verified resolver and
            # snapshot; the second must also resolve the current binding.
            return _gate_dispatch(scope, claim, cursor, deadline, current, resolve=encrypt)

        outcome = _migrate_row(
            spec,
            pk,
            lock_job=lock_job,
            record=record,
            scope=scope,
            expected=envelope,
            dispatch=gate,
        )
    else:
        if prepared.pk != pk:
            raise MigrationRunnerError("Prepared migration primary key changed.")
        outcome = _commit_prepared(
            spec,
            prepared.storage,
            prepared.envelope,
            prepared.policy,
            prepared.prepared,
            lock_job,
            record,
            scope=scope,
        )
    if outcome in _COUNTERS and not recorded:
        raise MigrationRunnerError("Migration outcome was not recorded.")
    return outcome


def _attempt(
    spec: RowMigration,
    claim: _Claim,
    pk: object,
    cursor: str | None,
    limits: RunLimits,
    deadline: float,
    scope: _BoundScope,
    envelope: EnvelopeBackend,
    *,
    background: bool = False,
    after_conflict: bool = False,
    pre_reserved: bool = False,
) -> tuple[RowOutcome | None, JobError | None, bool]:
    error: JobError | None = JobError.CONFLICT if after_conflict else None
    conflicted = after_conflict
    first = int(after_conflict)
    if after_conflict and not _retry_wait(spec.using, 0, deadline, background):
        return None, JobError.CONFLICT, conflicted
    for attempt in range(first, _MAX_ATTEMPTS):
        scope.check()
        if pre_reserved and attempt == first:
            reserved = _gate_dispatch(scope, claim, cursor, deadline, envelope, resolve=False)
        else:
            reserved = (
                _reserve(spec.using, claim, limits.rate_limit, deadline, background=True)
                if background
                else _reserve(spec.using, claim, limits.rate_limit, deadline)
            )
        scope.check()
        if not reserved:
            return None, error, conflicted
        try:
            outcome = _apply_row(spec, claim, pk, cursor, scope, envelope, deadline)
        except _DispatchDeferred:
            return None, error, conflicted
        except _ScopeChanged:
            return None, JobError.POLICY_CHANGED, conflicted
        except RetryableTransportError:
            error = JobError.TRANSPORT
            if after_conflict:
                return None, error, conflicted
        except MigrationStorageError as exc:
            if not exc.retryable:
                return None, JobError.STORAGE_ERROR, conflicted
            error = JobError.DATABASE_BUSY
            if after_conflict:
                return None, error, conflicted
        except BackendUnavailableError:
            return None, JobError.BACKEND_UNAVAILABLE, conflicted
        except InvalidCiphertextError:
            return None, JobError.INVALID_CIPHERTEXT, conflicted
        else:
            if outcome in _COUNTERS:
                return outcome, None, conflicted
            if outcome == RowOutcome.POLICY_CHANGED:
                return None, JobError.POLICY_CHANGED, conflicted
            if outcome != RowOutcome.CONFLICT:
                return None, JobError.UNEXPECTED, conflicted
            error = JobError.CONFLICT
            conflicted = True
        if attempt + 1 == _MAX_ATTEMPTS:
            return None, error, conflicted
        if not _retry_wait(spec.using, attempt, deadline, background):
            return None, error, conflicted
    raise AssertionError("Invalid migration retry budget.")


def _retry_wait(using: str, attempt: int, deadline: float, background: bool) -> bool:
    # Bounded deterministic backoff for synchronous execution. Refuse an
    # ambient transaction a failing provider may have left before waiting.
    _db(using)
    delay = 0.05 * (2**attempt)
    if background:
        delay += uniform(0, delay)
    if delay >= deadline - monotonic():
        return False
    sleep(delay)
    return True


def _window_error(error: Exception) -> JobError:
    if isinstance(error, _ScopeChanged):
        return JobError.POLICY_CHANGED
    if isinstance(error, MigrationStorageError):
        return JobError.DATABASE_BUSY if error.retryable else JobError.STORAGE_ERROR
    if isinstance(error, InvalidCiphertextError):
        return JobError.INVALID_CIPHERTEXT
    if isinstance(error, RetryableTransportError):
        return JobError.TRANSPORT
    if isinstance(error, BackendUnavailableError):
        return JobError.BACKEND_UNAVAILABLE
    if isinstance(error, BatchOperationError):
        return {
            BatchFailureReason.INVALID_CIPHERTEXT: JobError.INVALID_CIPHERTEXT,
            BatchFailureReason.RETRYABLE_TRANSPORT: JobError.TRANSPORT,
            BatchFailureReason.BACKEND_UNAVAILABLE: JobError.BACKEND_UNAVAILABLE,
            BatchFailureReason.INVALID_RESULT: JobError.BACKEND_UNAVAILABLE,
        }.get(error.reason, JobError.UNEXPECTED)
    raise AssertionError("Unrecognized migration window failure.")


def _run_page(
    spec: RowMigration,
    claim: _Claim,
    rows: list[object],
    cursor: str | None,
    limits: RunLimits,
    deadline: float,
    scope: _BoundScope,
    envelope: EnvelopeBackend,
    *,
    native: bool,
    background: bool,
) -> tuple[str | None, JobState | None, JobError | None]:
    offset = 0
    # Only a failed, not-yet-dispatched admission of the next contiguous PK
    # may carry its already-charged permit into the following window.
    lookahead: int | None = None
    using = spec.using
    while offset < len(rows):
        if monotonic() >= deadline:
            return cursor, JobState.READY, None
        scope.check()
        if lookahead != offset:
            lookahead = None
        window = (
            Window(scope, envelope)
            if native
            and len(rows) - offset > 1
            and deadline - monotonic() > _WINDOW_MIN_SLICE_SECONDS
            else None
        )
        if window is None or not window.native:
            pk = rows[offset]
            pre_reserved = lookahead == offset
            lookahead = None
            outcome, error, _ = _attempt(
                spec,
                claim,
                pk,
                cursor,
                limits,
                deadline,
                scope,
                envelope,
                background=background,
                pre_reserved=pre_reserved,
            )
            if error is not None:
                return cursor, JobState.PAUSED, error
            if outcome is None:
                return cursor, JobState.READY, None
            cursor = _encode_cursor(pk)
            offset += 1
            continue

        def dispatch(window: Window = window, cursor: str | None = cursor) -> bool:
            return _gate_dispatch(scope, claim, cursor, deadline, window.envelope, resolve=True)

        try:
            gather_until = deadline
            for index in range(offset, min(offset + window.max_rows, len(rows))):
                if window.full():
                    break
                scope.check()
                pk = rows[index]
                _encode_cursor(pk)
                if lookahead == index:
                    lookahead = None
                    reserved = _gate_dispatch(
                        scope, claim, cursor, gather_until, window.envelope, resolve=False
                    )
                else:
                    reserved = _reserve(
                        using, claim, limits.rate_limit, gather_until, background=background
                    )
                if not reserved:
                    break
                if not window.admit(pk):
                    lookahead = index
                    break
                if index == offset:
                    gather_until = min(deadline, monotonic() + _WINDOW_GATHER_SECONDS)
            scope.check()
            if not window.can_batch:
                # No logical multi-row crypto has begun. Hand every admitted
                # row's already-paced permit to the scalar attempt loop; do
                # not charge it a second time just to preserve scalar retries.
                if not window.admitted:
                    return cursor, JobState.READY, None
                for pk in rows[offset : offset + window.admitted]:
                    outcome, error, conflicted = _attempt(
                        spec,
                        claim,
                        pk,
                        cursor,
                        limits,
                        deadline,
                        scope,
                        envelope,
                        background=background,
                        pre_reserved=True,
                    )
                    if error is not None:
                        return cursor, JobState.PAUSED, error
                    if outcome is None:
                        return cursor, JobState.READY, None
                    cursor = _encode_cursor(pk)
                    offset += 1
                    if conflicted:
                        # The scalar retry refreshed the current row. Do not
                        # promote any permit from the abandoned suffix after
                        # that conflict, even though its retry succeeded.
                        lookahead = None
                        break
                continue
            prepared_rows = window.prepare(dispatch)
            if not prepared_rows:
                # A known deadline refusal is not an ambiguous provider
                # failure. Persist scalar fallback for the next fresh claim
                # instead of repeatedly selecting the same too-slow window.
                return cursor, JobState.READY, JobError.WINDOW_DEADLINE
            for ready in prepared_rows:
                # The admitted crypto phases have both completed. Finish this
                # bounded prepared prefix cooperatively, as for a scalar row;
                # each CAS remains fenced by lease, checkpoint and policy.
                outcome = _apply_row(
                    spec, claim, ready.pk, cursor, scope, envelope, deadline, prepared=ready
                )
                if outcome == RowOutcome.POLICY_CHANGED:
                    return cursor, JobState.PAUSED, JobError.POLICY_CHANGED
                if outcome == RowOutcome.CONFLICT:
                    lookahead = None
                    # The CAS did not write. Retry only that row against a
                    # fresh snapshot, not against the discarded prepared
                    # suffix. No provider/ambiguous DB failure is replayed.
                    outcome, error, _ = _attempt(
                        spec,
                        claim,
                        ready.pk,
                        cursor,
                        limits,
                        deadline,
                        scope,
                        envelope,
                        background=background,
                        after_conflict=True,
                    )
                    if error is not None:
                        return cursor, JobState.PAUSED, error
                    if outcome is None:
                        return cursor, JobState.READY, None
                    cursor = _encode_cursor(ready.pk)
                    offset += 1
                    break
                if outcome not in _COUNTERS:
                    return cursor, JobState.PAUSED, JobError.UNEXPECTED
                cursor = _encode_cursor(ready.pk)
                offset += 1
        except (
            _ScopeChanged,
            MigrationStorageError,
            InvalidCiphertextError,
            BackendUnavailableError,
            BatchOperationError,
        ) as exc:
            return cursor, JobState.PAUSED, _window_error(exc)
    return cursor, None, None


def _run(
    using: str, claim: _Claim, limits: RunLimits, deadline: float, *, remaining: int | None = None
) -> tuple[JobState, JobError | None]:
    ready_hint = JobError.WINDOW_DEADLINE if claim.window_deadline else None
    if remaining == 0:
        return JobState.READY, ready_hint
    job = _job(using, claim.job_id)
    spec = make_spec(
        using=using,
        model_label=job.model_label,
        field_name=job.field_name,
        source=job.source_route,
        target=job.target_route,
    )
    scope = _BoundScope.read(spec)
    envelope = _validate_spec(spec, scope=scope)
    native = (
        not claim.prefer_scalar
        and envelope._limits.max_batch_items > 1
        and envelope._has_native_sync_batch(encrypt=False)
        and envelope._has_native_sync_batch(encrypt=True)
    )
    field, cursor = scope.pk_field, job.cursor
    while monotonic() < deadline:
        # Fence each scan before fetching even its bounded identifiers.
        _db(using)
        with transaction.atomic(using=using, durable=True):
            _, locked_job, _ = _lock_claim(using, claim)
            scope.check()
            _check_checkpoint(spec, locked_job, cursor)
        scope.check()
        page_size = limits.batch_size if remaining is None else min(limits.batch_size, remaining)
        rows = _batch(spec, cursor, field, page_size)
        scope.check()
        if not rows:
            return JobState.SCAN_FINISHED, None
        cursor, state, error = _run_page(
            spec,
            claim,
            rows,
            cursor,
            limits,
            deadline,
            scope,
            envelope,
            native=native,
            background=remaining is not None,
        )
        if state is not None:
            return state, ready_hint if state == JobState.READY and error is None else error
        if remaining is not None:
            return JobState.READY, ready_hint
    return JobState.READY, ready_hint


def _run_claimed(
    using: str,
    claim: _Claim,
    limits: RunLimits,
    deadline: float,
    *,
    remaining: int | None = None,
    record: Callable[[MigrationJob], None] | None = None,
) -> JobReport:
    try:
        state, error = _run(using, claim, limits, deadline, remaining=remaining)
        return _finish(using, claim, state, error, record)
    except _LeaseLost:
        # Another session paused, cancelled or took this claim. Never operate
        # on its lease, and report only the durable state.
        return _finish(
            using,
            claim,
            JobState.READY,
            JobError.WINDOW_DEADLINE if claim.window_deadline else None,
            record=record,
        )
    except _InvalidCursor:
        error = JobError.INVALID_CURSOR
    except _ScopeChanged:
        error = JobError.POLICY_CHANGED
    except (ConfigurationError, ImproperlyConfigured):
        error = JobError.CONFIGURATION
    except DatabaseError:
        error = JobError.STORAGE_ERROR
    except Exception:  # noqa: BLE001 - never emit source values from application exceptions
        error = JobError.UNEXPECTED
    return _finish(using, claim, JobState.PAUSED, error, record)


def run_job(using: str, job_id: UUID, *, limits: RunLimits = RunLimits()) -> JobReport:
    """Run a bounded slice of an existing synchronous job and return its durable report.

    Use a configured PostgreSQL alias with idle autocommit. The runner resumes from
    the stored checkpoint and can recover an expired claim. Resume a paused job explicitly. Terminal jobs require a new job ID.
    """
    _db(using)
    if type(limits) is not RunLimits:
        raise MigrationRunnerError("Invalid migration run limits.")
    deadline = monotonic() + limits.max_duration
    claim, report = _claim(using, job_id)
    if claim is None:
        return report
    return _run_claimed(using, claim, limits, deadline)


def dry_run(spec: RowMigration, *, limits: RunLimits = RunLimits()) -> DryRunReport:
    """Authenticate and classify one bounded sample of the specified field.

    A dry run may contact the configured provider but does not encrypt, change
    rows, create or reclaim a durable job, or establish complete inventory.
    """
    _db(spec.using)
    if type(limits) is not RunLimits:
        raise MigrationRunnerError("Invalid migration run limits.")
    field = _scope(spec)
    deadline = monotonic() + limits.max_duration
    _validate_spec(spec)
    rows = _batch(spec, None, field, limits.batch_size + 1)
    counts: dict[RowOutcome, int] = {}
    inspected = 0
    for pk in rows[: limits.batch_size]:
        if monotonic() >= deadline:
            break
        _encode_cursor(pk)
        started = monotonic()
        result = inspect_row(spec, pk)
        counts[result] = counts.get(result, 0) + 1
        inspected += 1
        wait = started + 1 / limits.rate_limit - monotonic()
        if inspected < min(len(rows), limits.batch_size) and wait > 0:
            if wait >= deadline - monotonic():
                break
            sleep(wait)
    return DryRunReport(
        inspected,
        counts.get(RowOutcome.NEEDS_MIGRATION, 0),
        counts.get(RowOutcome.ALREADY_TARGET, 0),
        counts.get(RowOutcome.OTHER_ROUTE, 0),
        counts.get(RowOutcome.NULL, 0),
        counts.get(RowOutcome.MISSING, 0),
        inspected < len(rows),
    )
