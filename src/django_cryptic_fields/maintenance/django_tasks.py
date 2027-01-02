"""Opt-in Django Tasks publisher for a qualified Ox worker and the DCF durable ledger."""

from __future__ import annotations

import logging
import re
import sys
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from typing import TYPE_CHECKING

import django
from django.apps import apps
from django.conf import settings
from django.db import router
from django.utils.module_loading import import_string

from ._delivery import ReconciliationReport

if TYPE_CHECKING:
    from django.tasks import Task

    from .dispatch import Publication

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_OX_BACKEND = "django_ox.backend.OxBackend"
_OX_VERSION = "1.10.0"
_REQUIRED_OPTIONS = {"MAX_ATTEMPTS": 1, "TASK_TIMEOUT": 70, "TASK_TIMEOUT_GRACE": 20}
_BYPASS_OPTIONS = ("TASK_TIMEOUTS", "WORKER_CLASS", "SCHEDULES", "SCHEDULE_SOURCE")
_LOG = logging.getLogger(__name__)


class DjangoTasksMigrationError(Exception):
    """Sanitized configuration or delivery error without queue/DB diagnostics."""


@dataclass(frozen=True, slots=True)
class _Config:
    database: str
    backend: str
    queue: str


def _name(value: object, setting: str, *, dedicated: bool = False) -> str:
    if (
        type(value) is not str
        or _NAME.fullmatch(value) is None
        or (dedicated and value == "default")
    ):
        raise DjangoTasksMigrationError(f"Set {setting} to an explicit maintenance name.")
    return value


def _require_runtime() -> None:
    if (
        django.VERSION[:2] not in {(6, 0), (6, 1)}
        or django.VERSION[3] != "final"
        or not (3, 12) <= sys.version_info[:2] < (3, 16)
        or sys.implementation.name != "cpython"
        or sys.platform != "linux"
    ):
        raise DjangoTasksMigrationError(
            "DCF Django Tasks requires stable Django 6.0 or 6.1 on Linux CPython 3.12–3.15."
        )
    try:
        supported = version("django-ox") == _OX_VERSION
    except PackageNotFoundError:
        supported = False
    if not supported:
        raise DjangoTasksMigrationError(
            "Install the qualified django-cryptic-fields[django-tasks] extra."
        )
    if not apps.is_installed("django_ox"):
        raise DjangoTasksMigrationError(
            "Install the django_ox Django app and apply its migrations."
        )


def _configuration() -> _Config:
    _require_runtime()
    database = _name(
        getattr(settings, "DCF_MIGRATION_TASKS_DATABASE", None), "DCF_MIGRATION_TASKS_DATABASE"
    )
    backend = _name(
        getattr(settings, "DCF_MIGRATION_TASKS_BACKEND", None),
        "DCF_MIGRATION_TASKS_BACKEND",
        dedicated=True,
    )
    queue = _name(
        getattr(settings, "DCF_MIGRATION_TASKS_QUEUE", None),
        "DCF_MIGRATION_TASKS_QUEUE",
        dedicated=True,
    )
    try:
        params = settings.TASKS.get(backend, {})
        declared = params.get("BACKEND")
        queues = params.get("QUEUES")
        if (
            declared != _OX_BACKEND
            or type(queues) not in (list, tuple)
            or tuple(queues) != (queue,)
        ):
            raise DjangoTasksMigrationError(
                "Configure a dedicated OxBackend alias with exactly one DCF queue."
            )
        for alias, other in settings.TASKS.items():
            if alias != backend:
                other_queues = other.get("QUEUES", ["default"])
                if not other_queues or queue in other_queues:
                    raise DjangoTasksMigrationError(
                        "Reserve the physical DCF queue exclusively for its maintenance backend."
                    )
        ox_backend = import_string(_OX_BACKEND)
        instance = import_string("django.tasks.task_backends")[backend]
        if type(instance) is not ox_backend or instance.queues != {queue}:
            raise DjangoTasksMigrationError("Restart with the exact configured DCF Tasks backend.")
        options = instance.options
        if any(
            type(options.get(key)) is not int or options[key] != value
            for key, value in _REQUIRED_OPTIONS.items()
        ) or any(key in options for key in _BYPASS_OPTIONS):
            raise DjangoTasksMigrationError(
                "Set MAX_ATTEMPTS=1, TASK_TIMEOUT=70, TASK_TIMEOUT_GRACE=20 on the "
                "DCF Tasks backend; do not define worker, schedule or per-queue overrides."
            )
        # Verify configured queue-store routing. The qualified
        # bulk API, unlike OxBackend.enqueue, does not route individual saves
        # with instance hints or fire model save signals.
        ox_task = apps.get_model("django_ox", "OxTask")
        if router.db_for_write(ox_task) != database:
            raise DjangoTasksMigrationError(
                "Route OxTask writes to the configured DCF PostgreSQL database alias."
            )
    except DjangoTasksMigrationError:
        raise
    except Exception:  # noqa: BLE001 - do not echo app imports, router or settings errors
        raise DjangoTasksMigrationError(
            "The configured DCF Tasks backend could not be loaded."
        ) from None
    return _Config(database, backend, queue)


def _publisher(using: str) -> Task:
    config = _configuration()
    if type(using) is not str or using != config.database:
        raise DjangoTasksMigrationError("Select exactly the configured DCF Tasks database alias.")
    from .django_tasks_worker import migration_batch

    if migration_batch.backend != config.backend or migration_batch.queue_name != config.queue:
        raise DjangoTasksMigrationError("Restart with the configured DCF Tasks alias and queue.")
    return migration_batch


def check_publisher(using: str) -> None:
    """Validate the configured Django Tasks publisher and refuse unsupported execution settings."""
    _publisher(using)


def _publish(task: Task, publication: Publication) -> None:
    enqueue_many = import_string("django_ox.bulk.enqueue_many")
    args = (publication.using, str(publication.job_id), str(publication.batch_id))
    (result,) = enqueue_many(task, [(args, {})])
    if (
        result.backend != task.backend
        or result.task.queue_name != task.queue_name
        or tuple(result.args) != args
        or result.kwargs
    ):
        raise DjangoTasksMigrationError("The queue acknowledgment did not match the publication.")


def reconcile(using: str) -> ReconciliationReport:
    """Reserve deliveries durably before publishing; the DCF ledger owns reconciliation and recovery."""
    from .dispatch import DispatchExecutor, reserve_publications

    task = _publisher(using)
    publications = reserve_publications(using, executor=DispatchExecutor.DJANGO_TASKS)
    published = 0
    for publication in publications:
        try:
            _publish(task, publication)
        except Exception:  # noqa: BLE001 - unknown queue outcome; reconcile, never immediately retry
            _LOG.warning("DCF migration publication uncertain; durable reconciliation will retry.")
        else:
            published += 1
    return ReconciliationReport(len(publications), published, len(publications) - published)
