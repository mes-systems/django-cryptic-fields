"""Create the optional maintenance ledger and its single durable fence."""

from django.db import migrations, models, router


def initialize_lease(apps, schema_editor):
    lease = apps.get_model("dcf_maintenance", "MigrationLease")
    alias = schema_editor.connection.alias
    if router.allow_migrate_model(alias, lease):
        lease.objects.using(alias).create(pk=1)


class Migration(migrations.Migration):
    initial = True
    dependencies = []  # noqa: RUF012 - Django migration class contract
    operations = [  # noqa: RUF012 - Django migration class contract
        migrations.CreateModel(
            name="MigrationJob",
            fields=[
                ("id", models.UUIDField(primary_key=True, editable=False, serialize=False)),
                ("database_alias", models.CharField(max_length=128)),
                ("model_label", models.CharField(max_length=255)),
                ("field_name", models.CharField(max_length=128)),
                ("source_route", models.CharField(max_length=128)),
                ("target_route", models.CharField(max_length=128)),
                (
                    "state",
                    models.CharField(
                        max_length=20,
                        choices=[
                            ("ready", "Ready"),
                            ("running", "Running"),
                            ("paused", "Paused"),
                            ("cancelled", "Cancelled"),
                            ("scan_finished", "Scan Finished"),
                        ],
                        default="ready",
                    ),
                ),
                (
                    "last_error",
                    models.CharField(
                        max_length=24,
                        choices=[
                            ("conflict", "Conflict"),
                            ("policy_changed", "Policy Changed"),
                            ("invalid_ciphertext", "Invalid Ciphertext"),
                            ("transport", "Transport"),
                            ("backend_unavailable", "Backend Unavailable"),
                            ("database_busy", "Database Busy"),
                            ("storage_error", "Storage Error"),
                            ("configuration", "Configuration"),
                            ("invalid_cursor", "Invalid Cursor"),
                            ("unexpected", "Unexpected"),
                        ],
                        blank=True,
                        default="",
                    ),
                ),
                ("cursor", models.CharField(max_length=1024, null=True, editable=False)),
                ("scanned", models.PositiveBigIntegerField(default=0)),
                ("migrated", models.PositiveBigIntegerField(default=0)),
                ("already_target", models.PositiveBigIntegerField(default=0)),
                ("other_route", models.PositiveBigIntegerField(default=0)),
                ("null_rows", models.PositiveBigIntegerField(default=0)),
                ("missing", models.PositiveBigIntegerField(default=0)),
            ],
        ),
        migrations.CreateModel(
            name="MigrationLease",
            fields=[
                (
                    "id",
                    models.PositiveSmallIntegerField(
                        primary_key=True,
                        default=1,
                        editable=False,
                        serialize=False,
                    ),
                ),
                ("job_id", models.UUIDField(null=True, editable=False)),
                ("token", models.UUIDField(null=True, editable=False)),
                ("expires_at", models.DateTimeField(null=True, editable=False)),
                ("next_start_at", models.DateTimeField(null=True, editable=False)),
            ],
            options={
                "constraints": [
                    models.CheckConstraint(
                        condition=models.Q(id=1),
                        name="dcf_one_migration_lease",
                    ),
                    models.CheckConstraint(
                        condition=(
                            models.Q(
                                job_id__isnull=True,
                                token__isnull=True,
                                expires_at__isnull=True,
                            )
                            | models.Q(
                                job_id__isnull=False,
                                token__isnull=False,
                                expires_at__isnull=False,
                            )
                        ),
                        name="dcf_migration_lease_complete",
                    ),
                ],
            },
        ),
        migrations.RunPython(
            initialize_lease,
            migrations.RunPython.noop,
            hints={"model_name": "migrationlease"},
        ),
    ]
