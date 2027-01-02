"""Durable, database-local control state. Never store field values or keys."""

from datetime import datetime
from typing import TYPE_CHECKING, ClassVar
from uuid import UUID

from django.db import models


class JobState(models.TextChoices):
    READY = "ready"
    RUNNING = "running"
    PAUSED = "paused"
    CANCELLED = "cancelled"
    SCAN_FINISHED = "scan_finished"


class JobError(models.TextChoices):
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


class MigrationJob(models.Model):
    """A fixed route transition on exactly one local model field and database."""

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


class MigrationLease(models.Model):
    """Singleton fencing and pacing across E.0 jobs on this PostgreSQL DB."""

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
