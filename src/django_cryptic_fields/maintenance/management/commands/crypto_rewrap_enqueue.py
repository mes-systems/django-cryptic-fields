"""Create, control, and reconcile durable background migration plans for an explicit executor."""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any

from django.core.management.base import BaseCommand, CommandError
from django.db import DatabaseError

from ....errors import ConfigurationError
from ... import celery, dispatch, django_tasks, runner
from ..._delivery import ReconciliationReport
from .crypto_rewrap import _duration, _parse_job, _positive_number


class Command(BaseCommand):
    help = "Queue an explicitly scoped DCF PostgreSQL migration through a configured executor."
    requires_system_checks = ()

    def add_arguments(self, parser):
        parser.add_argument("--database", required=True, help="Configured maintenance alias.")
        parser.add_argument(
            "--executor",
            choices=dispatch.DispatchExecutor.values,
            default=dispatch.DispatchExecutor.CELERY,
            help="Immutable executor for this job (default celery).",
        )
        parser.add_argument("--model", help="Django model in app_label.ModelName form.")
        parser.add_argument("--field", help="Local encrypted field name.")
        parser.add_argument("--from-key", help="Source logical route as suite:key-id:version.")
        parser.add_argument("--to-key", help="Target logical route as suite:key-id:version.")
        parser.add_argument("--job-id", help="Operator-supplied UUID for idempotent scheduling.")
        parser.add_argument("--batch-size", help="Rows per logical batch (default 100).")
        parser.add_argument("--rate-limit", help="Paced row reservations per second (default 20).")
        parser.add_argument("--max-duration", help="Cooperative task budget (default 60s).")
        parser.add_argument(
            "--max-in-flight", help="Maximum outstanding logical batches (default 2)."
        )
        actions = parser.add_mutually_exclusive_group()
        actions.add_argument(
            "--resume", action="store_true", help="Resume a paused background job."
        )
        actions.add_argument("--reconcile", action="store_true", help="Publish due batches once.")

    def handle(self, *args: Any, **options: Any) -> None:
        try:
            self._handle(options)
        except CommandError:
            raise
        except (
            celery.CeleryMigrationError,
            django_tasks.DjangoTasksMigrationError,
            runner.MigrationRunnerError,
        ) as error:
            raise CommandError(str(error)) from None
        except ConfigurationError:
            raise CommandError("Migration configuration is invalid.") from None
        except DatabaseError:
            raise CommandError("Migration database operation failed.") from None
        except Exception:  # noqa: BLE001 - don't echo application data or transport failures
            raise CommandError("Migration enqueue failed; inspect durable job status.") from None

    def _emit(self, result: runner.JobReport | ReconciliationReport) -> None:
        self.stdout.write(json.dumps(asdict(result), default=str, sort_keys=True))
        self.stdout.flush()

    def _handle(self, options: dict[str, Any]) -> None:
        using = options["database"]
        job_id = _parse_job(options["job_id"])
        scope = tuple(options[key] for key in ("model", "field", "from_key", "to_key"))
        limits = tuple(
            options[key] for key in ("batch_size", "rate_limit", "max_duration", "max_in_flight")
        )
        resume, reconcile_only = options["resume"], options["reconcile"]
        if resume or reconcile_only:
            if (
                (resume and reconcile_only)
                or (resume and job_id is None)
                or (reconcile_only and job_id is not None)
                or any(value is not None for value in scope + limits)
            ):
                raise CommandError(
                    "Resume requires one job ID; reconciliation accepts only a database."
                )
        elif not all(value is not None for value in scope):
            raise CommandError("Specify --model, --field, --from-key, and --to-key together.")

        try:
            executor = dispatch.DispatchExecutor(options["executor"])
        except ValueError:
            raise CommandError("Invalid background migration executor.") from None
        adapter = celery if executor == dispatch.DispatchExecutor.CELERY else django_tasks
        adapter.check_publisher(using)
        if resume:
            if job_id is None:
                raise CommandError("Specify --job-id to resume a background migration.")
            self._emit(dispatch.resume_job(using, job_id, executor=executor))
        elif not reconcile_only:
            batch_size, rate_limit, duration, max_in_flight = limits
            model, field, source, target = scope
            spec = runner.make_spec(
                using=using, model_label=model, field_name=field, source=source, target=target
            )
            requested = dispatch.DispatchLimits(
                batch_size=_positive_number(100 if batch_size is None else batch_size),
                rate_limit=_positive_number(20 if rate_limit is None else rate_limit),
                max_duration=_duration(60 if duration is None else duration),
                max_in_flight=_positive_number(2 if max_in_flight is None else max_in_flight),
            )
            self._emit(
                dispatch.enqueue_job(spec, job_id=job_id, limits=requested, executor=executor)
            )
        publication = adapter.reconcile(using)
        self._emit(publication)
        if publication.publication_uncertain:
            raise CommandError(
                "Publication uncertain; job is durable and reconciliation can retry."
            )
