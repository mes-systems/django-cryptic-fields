"""Durable database-local maintenance control state; never store field values or keys."""

from datetime import datetime
from typing import TYPE_CHECKING, ClassVar
from uuid import UUID

from django.db import models


class JobState(models.TextChoices):
    """Persisted migration lifecycle, including paused and terminal states."""

    READY = "ready"
    RUNNING = "running"
    PAUSED = "paused"
    CANCELLED = "cancelled"
    SCAN_FINISHED = "scan_finished"


class JobError(models.TextChoices):
    """Bounded last_error categories, including the nonterminal window deadline hint."""

    CONFLICT = "conflict"
    POLICY_CHANGED = "policy_changed"
    INVALID_CIPHERTEXT = "invalid_ciphertext"
    TRANSPORT = "transport"
    BACKEND_UNAVAILABLE = "backend_unavailable"
    DATABASE_BUSY = "database_busy"
    STORAGE_ERROR = "storage_error"
    CONFIGURATION = "configuration"
    INVALID_CURSOR = "invalid_cursor"
    UNEXPECTED = "unexpected"
    DISPATCH_EXHAUSTED = "dispatch_exhausted"
    WINDOW_DEADLINE = "window_deadline"


class DispatchExecutor(models.TextChoices):
    """Persisted owner of a background migration plan."""

    CELERY = "celery"
    DJANGO_TASKS = "django-tasks", "Django Tasks"


class MigrationJob(models.Model):
    """Durable route transition, checkpoint, and outcome counts for one local field."""

    objects = models.Manager()

    if TYPE_CHECKING:
        id: UUID
        database_alias: str
        model_label: str
        field_name: str
        source_route: str
        target_route: str
        state: str
        last_error: str
        cursor: str | None
        scanned: int
        migrated: int
        already_target: int
        other_route: int
        null_rows: int
        missing: int
    else:
        id = models.UUIDField(primary_key=True, editable=False)
        database_alias = models.CharField(max_length=128)
        model_label = models.CharField(max_length=255)
        field_name = models.CharField(max_length=128)
        source_route = models.CharField(max_length=128)
        target_route = models.CharField(max_length=128)
        state = models.CharField(max_length=20, choices=JobState, default=JobState.READY)
        last_error = models.CharField(max_length=24, choices=JobError, blank=True, default="")
        # This is an operator-only, bounded row identifier, not field data.
        cursor = models.CharField(max_length=1024, null=True, editable=False)
        scanned = models.PositiveBigIntegerField(default=0)
        migrated = models.PositiveBigIntegerField(default=0)
        already_target = models.PositiveBigIntegerField(default=0)
        other_route = models.PositiveBigIntegerField(default=0)
        null_rows = models.PositiveBigIntegerField(default=0)
        missing = models.PositiveBigIntegerField(default=0)

    class Meta:
        indexes: ClassVar[list[models.Index]] = [
            models.Index(
                fields=["id"],
                condition=models.Q(state=JobState.PAUSED, last_error=JobError.DISPATCH_EXHAUSTED),
                name="dcf_dispatch_exhausted",
            )
        ]


class MigrationLease(models.Model):
    """Singleton database-local execution lease and row reservation clock for maintenance jobs."""

    objects = models.Manager()

    if TYPE_CHECKING:
        id: int
        job_id: UUID | None
        token: UUID | None
        expires_at: datetime | None
        next_start_at: datetime | None
    else:
        id = models.PositiveSmallIntegerField(primary_key=True, default=1, editable=False)
        job_id = models.UUIDField(null=True, editable=False)
        token = models.UUIDField(null=True, editable=False)
        expires_at = models.DateTimeField(null=True, editable=False)
        next_start_at = models.DateTimeField(null=True, editable=False)

    class Meta:
        constraints: ClassVar[list[models.CheckConstraint]] = [
            models.CheckConstraint(condition=models.Q(id=1), name="dcf_one_migration_lease"),
            models.CheckConstraint(
                condition=(
                    models.Q(job_id__isnull=True, token__isnull=True, expires_at__isnull=True)
                    | models.Q(job_id__isnull=False, token__isnull=False, expires_at__isnull=False)
                ),
                name="dcf_migration_lease_complete",
            ),
        ]


class MigrationDispatch(models.Model):
    """Immutable background execution plan with at most one outstanding logical batch per job."""

    objects = models.Manager()

    if TYPE_CHECKING:
        job_id: UUID
        executor: str
        batch_size: int
        rate_limit: int
        max_duration: int
        max_in_flight: int
        batch_start_scanned: int | None
        publication_id: UUID | None
        attempts: int
        next_dispatch_at: datetime | None
    else:
        job = models.OneToOneField(
            MigrationJob,
            primary_key=True,
            on_delete=models.CASCADE,
            related_name="background_dispatch",
        )
        executor = models.CharField(
            max_length=12, choices=DispatchExecutor, default=DispatchExecutor.CELERY, editable=False
        )
        batch_size = models.PositiveSmallIntegerField()
        rate_limit = models.PositiveSmallIntegerField()
        max_duration = models.PositiveSmallIntegerField()
        max_in_flight = models.PositiveSmallIntegerField()
        # A non-null starting count consumes one global logical batch slot.
        batch_start_scanned = models.PositiveBigIntegerField(null=True)
        publication_id = models.UUIDField(null=True, unique=True, editable=False)
        attempts = models.PositiveSmallIntegerField(default=0)
        # NULL disables dispatch but keeps the immutable plan for explicit resume.
        next_dispatch_at = models.DateTimeField(null=True)

    class Meta:
        constraints: ClassVar[list[models.CheckConstraint]] = [
            models.CheckConstraint(
                condition=models.Q(executor__in=DispatchExecutor.values),
                name="dcf_dispatch_executor",
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(batch_start_scanned__isnull=False)
                    | models.Q(publication_id__isnull=True, attempts=0)
                ),
                name="dcf_dispatch_batch_complete",
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(batch_size__range=(1, 1000), rate_limit__range=(1, 100))
                    & models.Q(max_duration__range=(1, 60), max_in_flight__range=(1, 8))
                    & models.Q(attempts__lte=5)
                ),
                name="dcf_dispatch_limits",
            ),
        ]
        indexes: ClassVar[list[models.Index]] = [
            models.Index(
                fields=["next_dispatch_at", "job"],
                name="dcf_dispatch_waiting",
                condition=models.Q(
                    batch_start_scanned__isnull=True, next_dispatch_at__isnull=False
                ),
            ),
            models.Index(
                fields=["rate_limit"],
                name="dcf_dispatch_rate",
                condition=models.Q(next_dispatch_at__isnull=False),
            ),
            models.Index(
                fields=["max_in_flight"],
                name="dcf_dispatch_slots",
                condition=models.Q(next_dispatch_at__isnull=False),
            ),
        ]
