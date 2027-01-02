"""Reserve durable background migration deliveries independently of a broker.

The database owns retries, pacing, and progress. Publish outside the ledger
transaction, and perform encryption outside ledger locks.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from random import uniform
from time import monotonic
from typing import Final
from uuid import UUID, uuid4

from django.db import transaction

from . import runner
from .models import (
    DispatchExecutor,
    JobError,
    JobState,
    MigrationDispatch,
    MigrationJob,
    MigrationLease,
)

__all__ = [
    "DispatchExecutor",
    "DispatchLimits",
    "Publication",
    "enqueue_job",
    "process_batch",
    "reserve_publications",
    "resume_job",
]

_PUBLICATION_ATTEMPTS: Final = 5
# A published message may be slow or its outcome unknown. Give a normal
# bounded worker time to drain before superseding its delivery generation.
_RETRY_BASE_SECONDS: Final = 120
_RETRY_MAX_SECONDS: Final = 480
_RUNNABLE = (JobState.READY, JobState.RUNNING)


@dataclass(frozen=True, slots=True)
class DispatchLimits:
    """Immutable background plan limits.

    The database shares the strictest active reservation rate and smallest
    outstanding delivery cap across its executors. The duration is a cooperative
    slice budget in seconds.
    """

    batch_size: int = 100
    rate_limit: int = 20
    max_duration: int = 60
    max_in_flight: int = 2

    def __post_init__(self) -> None:
        for value, maximum in (
            (self.batch_size, 1000),
            (self.rate_limit, 100),
            (self.max_duration, 60),
            (self.max_in_flight, 8),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise runner.MigrationRunnerError("Invalid background migration limits.")


@dataclass(frozen=True, slots=True)
class Publication:
    """Reserved delivery identifiers: database alias, job UUID, and publication UUID; no field values or keys."""

    using: str
    job_id: UUID
    batch_id: UUID


def _validate_executor(executor: DispatchExecutor) -> None:
    if type(executor) is not DispatchExecutor:
        raise runner.MigrationRunnerError("Invalid background migration executor.")


def enqueue_job(
    spec: runner.RowMigration,
    *,
    limits: DispatchLimits = DispatchLimits(),
    job_id: UUID | None = None,
    executor: DispatchExecutor = DispatchExecutor.CELERY,
) -> runner.JobReport:
    """Register a scoped job and its immutable background execution plan without publishing a task."""
    _validate_executor(executor)
    if type(spec) is not runner.RowMigration or type(limits) is not DispatchLimits:
        raise runner.MigrationRunnerError("Invalid background migration scope or limits.")
    using = spec.using
    runner._db(using)
    runner._scope(spec)
    with transaction.atomic(using=using, durable=True):
        lease = runner._locked_lease(using)
        job = runner._create_or_find(spec, job_id, lock=True)
        now = runner._db_now(using)
        plan = MigrationDispatch.objects.using(using).filter(pk=job.id).first()
        if plan is not None:
            if plan.executor != executor:
                raise runner.MigrationRunnerError(
                    "The background migration executor is already fixed."
                )
            if _limits(plan) != limits:
                raise runner.MigrationRunnerError("Background migration limits are already fixed.")
            return runner._report(job)
        if job.state in (JobState.CANCELLED, JobState.SCAN_FINISHED):
            raise runner.MigrationRunnerError("This migration job is terminal; create a new job.")
        if (
            runner._lease_live(lease, now)
            and not MigrationDispatch.objects.using(using).filter(pk=lease.job_id).exists()
        ):
            raise runner.MigrationRunnerError("Wait for the synchronous migration runner to drain.")
        if job.state in _RUNNABLE and runner._occupied_dispatch_slots(using) > limits.max_in_flight:
            raise runner.MigrationRunnerError("Wait for existing background batches to drain.")
        _revoke_stale_claim(using, lease, job, now)
        MigrationDispatch.objects.using(using).bulk_create(
            [
                MigrationDispatch(
                    job_id=job.id,
                    executor=executor,
                    batch_size=limits.batch_size,
                    rate_limit=limits.rate_limit,
                    max_duration=limits.max_duration,
                    max_in_flight=limits.max_in_flight,
                    next_dispatch_at=now if job.state in _RUNNABLE else None,
                )
            ]
        )
        return runner._report(job)


def resume_job(
    using: str, job_id: UUID, *, executor: DispatchExecutor = DispatchExecutor.CELERY
) -> runner.JobReport:
    """Resume a paused job with its persisted executor; stale deliveries remain unable to claim it."""
    _validate_executor(executor)
    return runner._control(using, job_id, JobState.READY, executor=executor)


def _limits(plan: MigrationDispatch) -> DispatchLimits:
    return DispatchLimits(plan.batch_size, plan.rate_limit, plan.max_duration, plan.max_in_flight)


def _retry_after(now: datetime, attempt: int) -> datetime:
    base = min(_RETRY_BASE_SECONDS * 2 ** (attempt - 1), _RETRY_MAX_SECONDS)
    return now + timedelta(seconds=base + uniform(0, 15))


def _revoke_stale_claim(
    using: str, lease: MigrationLease, job: MigrationJob, now: datetime
) -> None:
    # Caller holds the singleton plus this job, and has checked its alias.
    # Revoke the exact old token before scheduling or republishing; an old
    # E.0 finish must not pause a job just adopted by E.1. Keep the pace clock.
    if lease.job_id == job.id:
        if runner._lease_live(lease, now):
            raise runner.MigrationRunnerError("Wait for the migration runner to drain.")
        runner._clear(lease, using)
    if job.state == JobState.RUNNING:
        runner._update_locked(job, using, state=JobState.READY)


def _publish(
    using: str, plan: MigrationDispatch, now: datetime, *, start_scanned: int
) -> Publication:
    batch_id = uuid4()
    attempt = plan.attempts + 1
    runner._update_locked(
        plan,
        using,
        batch_start_scanned=start_scanned,
        publication_id=batch_id,
        attempts=attempt,
        next_dispatch_at=_retry_after(now, attempt),
    )
    return Publication(using, plan.job_id, batch_id)


def reserve_publications(
    using: str, *, executor: DispatchExecutor = DispatchExecutor.CELERY
) -> tuple[Publication, ...]:
    """Commit a bounded set of delivery reservations for one executor and return their IDs.

    The caller publishes after this function returns. All executors share the
    lease, pacing, capacity, and admission circuit. The owning executor alone can
    allocate the next delivery generation.

    A broker acknowledgement is not progress. Failed or uncertain publication and
    lost workers recover through the database-clock cooldown and finite attempt
    budget. Exhaustion stops new descriptors across this database until explicitly
    addressed; existing descriptors can still reconcile. Stale deliveries are
    rejected, not recalled from the broker.
    """
    _validate_executor(executor)
    runner._db(using)
    result: list[Publication] = []
    with transaction.atomic(using=using, durable=True):
        lease = runner._locked_lease(using)
        now = runner._db_now(using)
        if runner._lease_live(lease, now):
            # Do not rotate a known pending delivery or consume its retry
            # budget while another bounded worker is occupying the only
            # execution slot. The next reconciliation can fill it promptly.
            return ()
        plans = MigrationDispatch.objects.using(using).filter(job__database_alias=using)
        pending = plans.filter(executor=executor, batch_start_scanned__isnull=False).order_by(
            "next_dispatch_at"
        )
        # At most eight occupied descriptors in the entire physical DB.
        for plan in pending:
            job = runner._job(using, plan.job_id, lock=True)
            if job.state not in _RUNNABLE or plan.next_dispatch_at is None:
                runner._dispatch_reset(using, plan, next_at=None)
                continue
            if plan.next_dispatch_at > now:
                continue
            start = plan.batch_start_scanned
            if start is None or not 0 <= job.scanned - start <= plan.batch_size:
                raise runner.MigrationRunnerError("Invalid durable background checkpoint.")
            _revoke_stale_claim(using, lease, job, now)
            if job.scanned - start == plan.batch_size:
                # The last row/ledger commit survived even if the worker and
                # its finalization did not. Never allocate another row to this
                # batch or require another attempt merely to release its slot.
                runner._dispatch_reset(using, plan, next_at=now)
            elif plan.attempts >= _PUBLICATION_ATTEMPTS:
                runner._update_locked(
                    job, using, state=JobState.PAUSED, last_error=JobError.DISPATCH_EXHAUSTED
                )
                runner._dispatch_reset(using, plan, next_at=None)
            else:
                result.append(_publish(using, plan, now, start_scanned=start))
        # A broker/worker lane that exhausted its delivery budget may be
        # unavailable for every job. Do not feed stale generations for a
        # waiting list of jobs into it. Key-specific crypto pauses have a
        # different error and do not open this circuit.
        if (
            MigrationJob.objects.using(using)
            .filter(state=JobState.PAUSED, last_error=JobError.DISPATCH_EXHAUSTED)
            .exists()
        ):
            return tuple(result)
        capacity = runner._dispatch_capacity(using)
        if capacity is None:
            return tuple(result)
        free = max(0, capacity - runner._occupied_dispatch_slots(using))
        waiting = plans.filter(
            batch_start_scanned__isnull=True,
            next_dispatch_at__lte=now,
            job__state__in=_RUNNABLE,
        ).order_by("next_dispatch_at", "job_id")[:free]
        # Admit the oldest eligible plans across both lanes. An executor can
        # publish only its own share of this global FIFO window; a faster
        # timer must not continually step around earlier work on another lane.
        for plan in waiting:
            if plan.executor != executor:
                continue
            job = runner._job(using, plan.job_id, lock=True)
            result.append(_publish(using, plan, now, start_scanned=job.scanned))
    return tuple(result)


def process_batch(
    using: str,
    job_id: UUID,
    batch_id: UUID,
    *,
    executor: DispatchExecutor = DispatchExecutor.CELERY,
) -> bool:
    """Consume a current, reserved delivery once on its persisted executor.

    Return True when the delivery was accepted for execution, not when every row
    was migrated. Return False for stale, inactive, or currently busy deliveries. Invalid
    configuration raises. The persisted plan and checkpoint determine recovery.
    """
    _validate_executor(executor)
    runner._db(using)
    runner._job_id(job_id)
    if type(batch_id) is not UUID:
        raise runner.MigrationRunnerError("Migration batch ID must be a UUID.")
    started = monotonic()
    with transaction.atomic(using=using, durable=True):
        lease = runner._locked_lease(using)
        now = runner._db_now(using)
        plan = (
            MigrationDispatch.objects.using(using)
            .filter(
                pk=job_id, publication_id=batch_id, executor=executor, job__database_alias=using
            )
            .first()
        )
        if plan is None:
            return False
        job = runner._job(using, job_id, lock=True)
        if job.state not in _RUNNABLE or plan.next_dispatch_at is None:
            return False
        if runner._lease_live(lease, now):
            # This exact generation *was* delivered but could not start.
            # Fence its duplicates, refund its attempt, and make it eligible
            # after the active holder drains. The occupied slot stays charged.
            runner._update_locked(
                plan,
                using,
                publication_id=None,
                attempts=plan.attempts - 1,
                next_dispatch_at=now,
            )
            return False
        limits = _limits(plan)
        start = plan.batch_start_scanned
        if start is None or not 0 <= job.scanned - start <= limits.batch_size:
            raise runner.MigrationRunnerError("Invalid durable background checkpoint.")
        remaining = limits.batch_size - (job.scanned - start)
        claim = runner._claim_locked(
            using,
            lease,
            job,
            now,
            recover_without_progress=plan.attempts > 1 and job.scanned == start,
        )
        # Consuming the publication and taking the shared lease commit
        # together. A lost task must be replaced by reconciliation rather
        # than by an unbounded frenzy of redelivered copies.
        runner._update_locked(plan, using, publication_id=None)

    def complete(job: MigrationJob) -> None:
        # Called inside the still-owned lease transaction, after _run's
        # checkpoint and possibly after a concurrently requested pause/resume.
        # Refetch the plan: the pre-crypto copy may predate operator controls.
        current = MigrationDispatch.objects.using(using).get(pk=job_id)
        if job.state not in _RUNNABLE:
            runner._dispatch_reset(using, current, next_at=None)
        elif job.scanned != start or current.attempts == 0:
            # Advance fairly to a new bounded slice after any progress or an
            # explicit pause/resume. Without progress, preserve the original
            # dispatch retry budget and cooldown.
            runner._dispatch_reset(using, current, next_at=runner._db_now(using))

    runner._run_claimed(
        using,
        claim,
        runner.RunLimits(limits.batch_size, limits.rate_limit, limits.max_duration),
        started + limits.max_duration,
        remaining=remaining,
        record=complete,
    )
    return True
