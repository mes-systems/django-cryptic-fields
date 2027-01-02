"""Run, inspect, pause, resume, or cancel a durable synchronous route migration."""

from __future__ import annotations

import json
import re
from dataclasses import asdict
from typing import Any
from uuid import UUID

from django.core.management.base import BaseCommand, CommandError
from django.db import DatabaseError

from ....errors import BackendUnavailableError, ConfigurationError, InvalidCiphertextError
from ... import runner
from ...row import MigrationStorageError

_DURATION = re.compile(r"([1-9][0-9]{0,4})([smh]?)")
_NUMBER = re.compile(r"[1-9][0-9]{0,3}")


def _positive_number(value: object) -> int:
    if type(value) is int:
        return value
    if type(value) is str and _NUMBER.fullmatch(value):
        return int(value)
    raise CommandError("Expected a bounded positive number.")


def _duration(value: object) -> int:
    if type(value) is int:
        return value
    match = _DURATION.fullmatch(value) if type(value) is str else None
    if match is None:
        raise CommandError("Duration must be a positive number with optional s, m or h.")
    return int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600}[match[2]]


def _parse_job(value: object) -> UUID | None:
    if value is None or type(value) is UUID:
        return value
    if type(value) is str and len(value) in (32, 36):
        try:
            return UUID(value)
        except ValueError:
            pass
    raise CommandError("Invalid migration job ID; expected UUID.")


class Command(BaseCommand):
    help = "Safely scan and migrate an explicitly scoped DCF field on PostgreSQL."
    requires_system_checks = ()

    def add_arguments(self, parser):
        parser.add_argument("--database", required=True, help="Explicit PostgreSQL database alias.")
        parser.add_argument("--model", help="Django model in app_label.ModelName form.")
        parser.add_argument("--field", help="Local encrypted field name.")
        parser.add_argument("--from-key", help="Source logical route as suite:key-id:version.")
        parser.add_argument("--to-key", help="Target logical route as suite:key-id:version.")
        parser.add_argument(
            "--job-id", help="Job UUID; supply your own UUID for idempotent creation."
        )
        parser.add_argument(
            "--batch-size", default=100, help="IDs per batch (1–1000; default 100)."
        )
        parser.add_argument(
            "--rate-limit",
            default=20,
            help="Paced row reservations per second (1–100; default 20), not a provider-start cap.",
        )
        parser.add_argument("--max-duration", default="30m", help="Cooperative limit, up to 1h.")
        action = parser.add_mutually_exclusive_group()
        action.add_argument("--dry-run", action="store_true", help="Inspect one read-only sample.")
        action.add_argument(
            "--status", action="store_true", help="Print durable status and counts."
        )
        action.add_argument("--resume", action="store_true", help="Resume a paused job and run it.")
        action.add_argument("--pause", action="store_true", help="Fence the current runner.")
        action.add_argument("--cancel", action="store_true", help="Fence and cancel the job.")

    def _emit(self, result: runner.JobReport | runner.DryRunReport) -> None:
        self.stdout.write(json.dumps(asdict(result), default=str, sort_keys=True))

    def handle(self, *args: Any, **options: Any) -> None:
        try:
            self._handle(options)
        except CommandError:
            raise
        except runner.MigrationRunnerError as error:
            raise CommandError(str(error)) from None
        except InvalidCiphertextError:
            raise CommandError("Migration inspection encountered invalid ciphertext.") from None
        except BackendUnavailableError:
            raise CommandError("Migration inspection backend is unavailable.") from None
        except ConfigurationError:
            raise CommandError("Migration configuration is invalid.") from None
        except (DatabaseError, MigrationStorageError):
            raise CommandError("Migration database operation failed.") from None
        except Exception:  # noqa: BLE001 - command failures must not print application input
            raise CommandError("Migration failed; inspect the job status.") from None

    def _handle(self, options: dict[str, Any]) -> None:
        using = options["database"]
        job_id = _parse_job(options["job_id"])
        scope = tuple(options[key] for key in ("model", "field", "from_key", "to_key"))
        actions = tuple(
            flag for flag in ("dry_run", "status", "resume", "pause", "cancel") if options[flag]
        )
        if len(actions) > 1:
            raise CommandError("Select exactly one migration action.")
        action = actions[0] if actions else None
        if action in ("status", "resume", "pause", "cancel"):
            if job_id is None or any(value is not None for value in scope):
                raise CommandError("This action requires only --database and --job-id as scope.")
            if action == "status":
                self._emit(runner.status(using, job_id))
                return
            if action == "pause":
                self._emit(runner.pause(using, job_id))
                return
            if action == "cancel":
                self._emit(runner.cancel(using, job_id))
                return

        limits = runner.RunLimits(
            batch_size=_positive_number(options["batch_size"]),
            rate_limit=_positive_number(options["rate_limit"]),
            max_duration=_duration(options["max_duration"]),
        )
        if any(value is not None for value in scope) or action == "dry_run":
            if not all(value is not None for value in scope):
                raise CommandError("Specify --model, --field, --from-key, and --to-key together.")
            if action == "dry_run" and job_id is not None:
                raise CommandError("A dry-run does not accept a job ID.")
            model, field, source, target = scope
            spec = runner.make_spec(
                using=using,
                model_label=model,
                field_name=field,
                source=source,
                target=target,
            )
            if action == "dry_run":
                self._emit(runner.dry_run(spec, limits=limits))
                return
            created = runner.create_job(spec, job_id=job_id)
            job_id = created.job_id
            # Expose recovery ID before invoking any provider.
            self.stdout.write(json.dumps({"job_id": str(job_id)}))
            self.stdout.flush()
        if job_id is None:
            raise CommandError("Specify a migration scope or existing --job-id.")
        if action == "resume":
            runner.resume(using, job_id)
        result = runner.run_job(using, job_id, limits=limits)
        self._emit(result)
        if result.state == "paused" and result.last_error is not None:
            raise CommandError("Migration paused at its durable checkpoint; inspect job status.")
