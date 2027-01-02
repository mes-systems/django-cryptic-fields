"""Importable worker entry point for the qualified Django Tasks/Ox executor."""

from __future__ import annotations

from typing import TYPE_CHECKING

from django.utils.module_loading import import_string

from ._delivery import canonical_uuid
from .django_tasks import DjangoTasksMigrationError, _configuration

if TYPE_CHECKING:
    from collections.abc import Callable

    from django.tasks import Task, TaskContext


def _register(function: Callable[..., None]) -> Task:
    config = _configuration()
    task = import_string("django.tasks.task")
    # Django 6.0 does not accept per-task timeout/attempt kwargs. Both
    # versions inherit the verified policy of the dedicated Ox backend.
    return task(backend=config.backend, queue_name=config.queue, takes_context=True)(function)


@_register
def migration_batch(context: TaskContext, *args: object, **kwargs: object) -> None:
    """Consume a reserved delivery by its exact IDs; return no application data."""
    if kwargs or len(args) != 3 or type(args[0]) is not str:
        return
    using = args[0]
    job_id, batch_id = (canonical_uuid(value) for value in args[1:])
    if job_id is None or batch_id is None:
        return

    try:
        config = _configuration()
        result = context.task_result
        if (
            using != config.database
            or result.backend != config.backend
            or result.task.queue_name != config.queue
        ):
            return
        from .dispatch import DispatchExecutor, process_batch

        process_batch(using, job_id, batch_id, executor=DispatchExecutor.DJANGO_TASKS)
    except Exception:  # noqa: BLE001 - Ox stores tracebacks; never record raw application errors
        raise DjangoTasksMigrationError(
            "DCF migration task did not finish; inspect durable job status."
        ) from None
