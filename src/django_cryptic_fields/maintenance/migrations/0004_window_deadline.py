"""Persist a non-terminal scalar fallback after a native window runs out of time."""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("dcf_maintenance", "0003_dispatch_executor")]  # noqa: RUF012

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
                    ("window_deadline", "Window Deadline"),
                ],
                default="",
                max_length=24,
            ),
        ),
    ]
