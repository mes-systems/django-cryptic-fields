"""Explicit Celery adapter for durable PostgreSQL migration batches.

Importing this module neither imports Celery nor sets up any Django models.
The database, not the broker or result backend, owns retries and progress.
"""

from __future__ import annotations

import logging
import re
import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING
from uuid import UUID

from django.conf import settings
from django.utils.module_loading import import_string

if TYPE_CHECKING:
    from celery import Celery
    from kombu import Queue

    from .dispatch import Publication

BATCH_TASK = "django_cryptic_fields.migration.batch"
_DEFAULT_QUEUE = "crypto_maintenance"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_APP_PATH = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_]*\.)+[A-Za-z_][A-Za-z0-9_]*")
_BROKER_TIMEOUT = 5.0
_SOFT_TIME_LIMIT = 70
_HARD_TIME_LIMIT = 90
_MESSAGE_TTL = 90
_LOG = logging.getLogger(__name__)


class CeleryMigrationError(Exception):
    """Sanitized operator-facing configuration, never a broker exception."""


@dataclass(frozen=True, slots=True)
class CeleryMigrationConfig:
    database: str
    queue: str


@dataclass(frozen=True, slots=True)
class ReconciliationReport:
    reserved: int
    published: int
    publication_uncertain: int


def _celery_class() -> type[Celery]:
    if not (3, 10) <= sys.version_info[:2] < (3, 15):
        raise CeleryMigrationError(
            "DCF Celery migration supports Python 3.10–3.14; use the synchronous runner here."
        )
    try:
        from celery import Celery, version_info
    except ImportError:
        raise CeleryMigrationError("Install django-cryptic-fields[celery] first.") from None
    if version_info[:2] != (5, 7) or version_info.releaselevel not in ("", "final"):
        raise CeleryMigrationError("DCF Celery migration requires stable Celery 5.7.") from None
    return Celery


def migration_config() -> CeleryMigrationConfig:
    """Resolve the single explicitly designated database and dedicated queue."""
    database = getattr(settings, "DCF_MIGRATION_CELERY_DATABASE", None)
    queue = getattr(settings, "DCF_MIGRATION_CELERY_QUEUE", _DEFAULT_QUEUE)
    if type(database) is not str or _NAME.fullmatch(database) is None:
        raise CeleryMigrationError("Set DCF_MIGRATION_CELERY_DATABASE to one database alias.")
    if type(queue) is not str or _NAME.fullmatch(queue) is None:
        raise CeleryMigrationError("Set DCF_MIGRATION_CELERY_QUEUE to a dedicated queue name.")
    return CeleryMigrationConfig(database=database, queue=queue)


def _validate_app(app: Celery) -> None:
    if app.conf.task_always_eager or app.conf.task_protocol != 2:
        raise CeleryMigrationError("DCF Celery migration requires a broker and task protocol 2.")
    accepted = app.conf.accept_content
    # Celery decodes each message before the DCF task runs. Setting only the
    # task serializer does not restrict accepted (potentially unsafe) formats.
    if (
        type(accepted) not in (list, tuple)
        or len(accepted) != 1
        or accepted[0] not in ("json", "application/json")
    ):
        raise CeleryMigrationError("The DCF Celery app must accept only JSON task messages.")


def _dedicated_queue(app: Celery, name: str) -> Queue:
    try:
        queue = app.amqp.queues[name]
    except KeyError:
        raise CeleryMigrationError("Declare the configured DCF maintenance queue first.") from None
    if queue.name != name:
        raise CeleryMigrationError("The DCF Celery queue must be its actual name, not an alias.")
    return queue


def _publisher(config: CeleryMigrationConfig) -> Celery:
    celery_class = _celery_class()
    path = getattr(settings, "DCF_MIGRATION_CELERY_APP", None)
    if type(path) is not str or len(path) > 255 or _APP_PATH.fullmatch(path) is None:
        raise CeleryMigrationError("Set DCF_MIGRATION_CELERY_APP to the dotted Celery app path.")
    try:
        app = import_string(path)
    except Exception:  # noqa: BLE001 - module initialization can contain secrets
        raise CeleryMigrationError("The configured Celery app could not be loaded.") from None
    if not isinstance(app, celery_class):
        raise CeleryMigrationError("The configured Celery app is not a Celery instance.")
    _validate_app(app)
    if not _registered(app, config.queue):
        raise CeleryMigrationError("Register the DCF migration task on this Celery app first.")
    _dedicated_queue(app, config.queue)
    try:
        # Instantiating the transport is lazy; no connection is opened here.
        with app.connection_for_write() as connection:
            _publish_transport(connection.transport.driver_name)
    except CeleryMigrationError:
        raise
    except Exception:  # noqa: BLE001 - malformed transport URLs may contain credentials
        raise CeleryMigrationError("The configured broker transport could not be loaded.") from None
    return app


def _publish_transport(driver: str) -> dict[str, object]:
    if driver == "py-amqp":
        return {
            "connect_timeout": _BROKER_TIMEOUT,
            "read_timeout": _BROKER_TIMEOUT,
            "write_timeout": _BROKER_TIMEOUT,
            "confirm_publish": True,
        }
    if driver == "redis":
        return {
            "socket_connect_timeout": _BROKER_TIMEOUT,
            "socket_timeout": _BROKER_TIMEOUT,
            "retry_on_timeout": False,
        }
    raise CeleryMigrationError("DCF migration publishing requires RabbitMQ (py-amqp) or Redis.")


def check_publisher(using: str) -> None:
    """Validate opt-in configuration before creating a durable background job."""
    config = migration_config()
    if type(using) is not str or config.database != using:
        raise CeleryMigrationError("Select exactly the configured DCF Celery database alias.")
    _publisher(config)


def _publish(app: Celery, queue: str, publication: Publication) -> None:
    from celery.app.routes import Router

    destination = _dedicated_queue(app, queue)
    with app.connection_for_write(connect_timeout=_BROKER_TIMEOUT) as connection:
        # Only tune this dedicated short-lived producer connection, never the
        # application's broker defaults, producer pool or worker I/O settings.
        connection.transport_options.update(_publish_transport(connection.transport.driver_name))
        connection.ensure_connection(max_retries=0)
        app.send_task(
            BATCH_TASK,
            args=(publication.using, str(publication.job_id), str(publication.batch_id)),
            argsrepr="(<DCF migration identifiers>)",
            kwargsrepr="{}",
            queue=destination,
            # Bypass application catch-all routes and Task annotations for
            # exchange/key. Celery declares the configured queue with its full
            # options, then uses the default direct exchange and exact queue
            # name so no shared exchange binding can fan out a DCF delivery.
            router=Router(queues=app.amqp.queues, app=app),
            exchange_type="direct",
            exchange=None,
            routing_key=None,
            connection=connection,
            serializer="json",
            delivery_mode=2,
            expires=_MESSAGE_TTL,
            soft_time_limit=_SOFT_TIME_LIMIT,
            time_limit=_HARD_TIME_LIMIT,
            ignore_result=True,
            add_to_parent=False,
            retry=False,
            timeout=_BROKER_TIMEOUT,
            confirm_timeout=_BROKER_TIMEOUT,
        )


def reconcile(using: str) -> ReconciliationReport:
    """Reserve durable publications, then send once outside the DB transaction.

    A normal return from send_task is not proof of delivery. Both a crash
    before publish and uncertain success recover through the same DB protocol.
    """
    from .dispatch import reserve_publications

    config = migration_config()
    if type(using) is not str or using != config.database:
        raise CeleryMigrationError("Select exactly the configured DCF Celery database alias.")
    app = _publisher(config)
    publications = reserve_publications(using)
    published = 0
    for publication in publications:
        try:
            _publish(app, config.queue, publication)
        except Exception:  # noqa: BLE001 - don't emit transport URL/errors or retry in broker
            _LOG.warning("DCF migration publication uncertain; durable reconciliation will retry.")
        else:
            published += 1
    return ReconciliationReport(len(publications), published, len(publications) - published)


def _canonical_uuid(value: object) -> UUID | None:
    if type(value) is not str or len(value) != 36:
        return None
    try:
        identifier = UUID(value)
    except ValueError:
        return None
    return identifier if str(identifier) == value else None


def _deliver(*args: object, **kwargs: object) -> None:
    if kwargs or len(args) != 3 or type(args[0]) is not str or len(args[0]) > 128:
        return
    using = args[0]
    job_id, batch_id = (_canonical_uuid(value) for value in args[1:])
    if job_id is None or batch_id is None:
        return
    try:
        config = migration_config()
        if using != config.database:
            return
        from .dispatch import process_batch

        process_batch(using, job_id, batch_id)
    except Exception:  # noqa: BLE001 - never forward raw application failures to Celery
        _LOG.error("DCF migration task did not finish; inspect durable job status.")


_TASK_OPTIONS = {
    # Never broker-requeue a poison delivery whose worker dies before claiming
    # it, nor publish a Celery retry outside the durable attempts budget.
    "acks_late": True,
    "acks_on_failure": True,
    "acks_on_timeout": True,
    "reject_on_worker_lost": False,
    "retry_on_worker_lost": False,
    "max_retries": 0,
    "ignore_result": True,
    "store_errors_even_if_ignored": False,
    "serializer": "json",
    "soft_time_limit": _SOFT_TIME_LIMIT,
    "time_limit": _HARD_TIME_LIMIT,
}


def _registered(app: Celery, queue: str) -> bool:
    task = app.tasks.get(BATCH_TASK)
    return (
        task is not None
        and task.run is _deliver
        and task.queue == queue
        and all(getattr(task, key, None) == value for key, value in _TASK_OPTIONS.items())
    )


def register_migration_tasks(app: Celery) -> None:
    """Register the app-local batch task without starting a worker or scheduler."""
    if not isinstance(app, _celery_class()):
        raise CeleryMigrationError("Register DCF tasks on an explicit Celery application.")
    _validate_app(app)
    config = migration_config()
    _dedicated_queue(app, config.queue)
    if BATCH_TASK not in app.tasks:
        app.task(
            name=BATCH_TASK,
            shared=False,
            lazy=False,
            queue=config.queue,
            **_TASK_OPTIONS,
        )(_deliver)
    if not _registered(app, config.queue):
        raise CeleryMigrationError("A DCF migration task name or safety option conflicts.")
