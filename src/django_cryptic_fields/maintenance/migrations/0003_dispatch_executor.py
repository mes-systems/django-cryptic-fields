"""Assign existing E.1 plans to Celery and persist ownership for new plans."""

from django.db import migrations, models

from django_cryptic_fields.maintenance.migrations._operations import AddExecutorField


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012 - Django migration class contract
        ("dcf_maintenance", "0002_background_dispatch"),
    ]

    operations = [  # noqa: RUF012 - Django migration class contract
        AddExecutorField(
            model_name="migrationdispatch",
            name="executor",
            field=models.CharField(
                choices=[("celery", "Celery"), ("django-tasks", "Django Tasks")],
                default="celery",
                editable=False,
                max_length=12,
            ),
        ),
        migrations.AddConstraint(
            model_name="migrationdispatch",
            constraint=models.CheckConstraint(
                condition=models.Q(executor__in=["celery", "django-tasks"]),
                name="dcf_dispatch_executor",
            ),
        ),
    ]
