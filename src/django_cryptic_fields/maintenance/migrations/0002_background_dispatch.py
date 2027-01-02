"""Add opt-in background plans and bounded dispatch descriptors."""

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012 - Django migration class contract
        ("dcf_maintenance", "0001_initial"),
    ]

    operations = [  # noqa: RUF012 - Django migration class contract
        migrations.AlterField(
            model_name="migrationjob",
            name="last_error",
            field=models.CharField(
                blank=True,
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
                    ("dispatch_exhausted", "Dispatch Exhausted"),
                ],
                default="",
                max_length=24,
            ),
        ),
        migrations.AddIndex(
            model_name="migrationjob",
            index=models.Index(
                fields=["id"],
                condition=models.Q(state="paused", last_error="dispatch_exhausted"),
                name="dcf_dispatch_exhausted",
            ),
        ),
        migrations.CreateModel(
            name="MigrationDispatch",
            fields=[
                (
                    "job",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.CASCADE,
                        primary_key=True,
                        related_name="background_dispatch",
                        serialize=False,
                        to="dcf_maintenance.migrationjob",
                    ),
                ),
                ("batch_size", models.PositiveSmallIntegerField()),
                ("rate_limit", models.PositiveSmallIntegerField()),
                ("max_duration", models.PositiveSmallIntegerField()),
                ("max_in_flight", models.PositiveSmallIntegerField()),
                ("batch_start_scanned", models.PositiveBigIntegerField(null=True)),
                ("publication_id", models.UUIDField(editable=False, null=True, unique=True)),
                ("attempts", models.PositiveSmallIntegerField(default=0)),
                ("next_dispatch_at", models.DateTimeField(null=True)),
            ],
            options={
                "indexes": [
                    models.Index(
                        condition=models.Q(
                            ("batch_start_scanned__isnull", True),
                            ("next_dispatch_at__isnull", False),
                        ),
                        fields=["next_dispatch_at", "job"],
                        name="dcf_dispatch_waiting",
                    ),
                    models.Index(
                        condition=models.Q(("next_dispatch_at__isnull", False)),
                        fields=["rate_limit"],
                        name="dcf_dispatch_rate",
                    ),
                    models.Index(
                        condition=models.Q(("next_dispatch_at__isnull", False)),
                        fields=["max_in_flight"],
                        name="dcf_dispatch_slots",
                    ),
                ],
                "constraints": [
                    models.CheckConstraint(
                        condition=models.Q(
                            ("batch_start_scanned__isnull", False),
                            models.Q(("attempts", 0), ("publication_id__isnull", True)),
                            _connector="OR",
                        ),
                        name="dcf_dispatch_batch_complete",
                    ),
                    models.CheckConstraint(
                        condition=models.Q(
                            ("batch_size__range", (1, 1000)),
                            ("rate_limit__range", (1, 100)),
                            ("max_duration__range", (1, 60)),
                            ("max_in_flight__range", (1, 8)),
                            ("attempts__lte", 5),
                        ),
                        name="dcf_dispatch_limits",
                    ),
                ],
            },
        ),
    ]
