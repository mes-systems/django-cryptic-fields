"""Installed-wheel production-lane contract, isolated to a disposable PostgreSQL.

Use the actual django-ox worker command. The only worker instrumentation
holds the synthetic crypto call or a completed row checkpoint so the parent
can terminate that specific subprocess at a known boundary. Neither the
queue, the lease, nor the worker watchdog is mocked.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager, nullcontext, redirect_stdout
from copy import deepcopy
from datetime import timedelta
from importlib import import_module
from importlib.util import find_spec
from io import StringIO
from pathlib import Path
from threading import Event
from time import monotonic, sleep
from typing import Any, cast
from unittest.mock import patch
from uuid import UUID, uuid4

import django
from django.apps import AppConfig
from django.core.management import call_command, execute_from_command_line
from django.core.management.base import CommandError
from django.db import connections, models
from django.db.migrations.executor import MigrationExecutor
from django.test import override_settings

from django_cryptic_fields import (
    AESGCMBackend,
    EncryptedTextField,
    EnvelopeBackend,
    EnvelopeSuite,
    KeyringSnapshot,
    RouteIdentity,
)

_APP = "dcf_e3_ox_fixture"
_USING = "default"
_DATABASE = "dcf_fields_ci"
_BACKEND = "dcf_rewrap"
_QUEUE = "crypto_maintenance"
_ORDINARY = "ordinary"
_WRONG_QUEUE = "fixture_wrong_route"
_SOURCE = RouteIdentity(EnvelopeSuite.AES_256_GCM, "fixture", 1)
_TARGET = RouteIdentity(EnvelopeSuite.AES_256_GCM, "fixture", 2)
_VALUE = "SYNTHETIC-E3-VALUE"
_SYNTHETIC_ERROR = "SYNTHETIC-E3-TRANSPORT-SECRET"


def _envelope(active, policy, purpose):
    return EnvelopeBackend(
        policy_id=policy,
        purpose=purpose,
        keyring=KeyringSnapshot(active=active, routes={_SOURCE: "old", _TARGET: "new"}),
        backends={"old": AESGCMBackend(b"x" * 32), "new": AESGCMBackend(b"y" * 32)},
    )


def _old(policy, purpose):
    return _envelope(_SOURCE, policy, purpose)


def _new(policy, purpose):
    return _envelope(_TARGET, policy, purpose)


def _ordinary():
    return "ordinary"


def _configure(root: Path, *, with_ox: bool = True):
    from django.conf import settings

    port = int(os.environ["DCF_TEST_POSTGRES_PORT"])
    if not 1024 <= port <= 65535:
        raise ValueError("Expected disposable loopback fixture port.")

    class FixtureApp(AppConfig):
        name = _APP
        path = str(root)

    settings.configure(
        DATABASES={
            _USING: {
                "ENGINE": "django.db.backends.postgresql",
                "HOST": "127.0.0.1",
                "PORT": port,
                "NAME": _DATABASE,
                "USER": _DATABASE,
                "PASSWORD": "temporary-dcf-ci-only",
                "OPTIONS": {"connect_timeout": 5},
            }
        },
        INSTALLED_APPS=[
            FixtureApp(_APP, sys.modules[__name__]),
            "django_cryptic_fields.maintenance.apps.MaintenanceConfig",
            *(["django_ox"] if with_ox else []),
        ],
        MIGRATION_MODULES={_APP: None},
        DEFAULT_AUTO_FIELD="django.db.models.AutoField",
        USE_TZ=True,
        DCF_FIELD_ENVELOPE_RESOLVER=_new,
        DCF_MIGRATION_TASKS_DATABASE=_USING,
        DCF_MIGRATION_TASKS_BACKEND=_BACKEND,
        DCF_MIGRATION_TASKS_QUEUE=_QUEUE,
        TASKS={
            "default": {
                "BACKEND": "django_ox.backend.OxBackend",
                "QUEUES": [_ORDINARY, _WRONG_QUEUE],
            },
            _BACKEND: {
                "BACKEND": "django_ox.backend.OxBackend",
                "QUEUES": [_QUEUE],
                "OPTIONS": {"MAX_ATTEMPTS": 1, "TASK_TIMEOUT": 70, "TASK_TIMEOUT_GRACE": 20},
            },
        },
    )
    django.setup()

    class Entry(models.Model):
        secret = EncryptedTextField(policy="fixture", purpose="ox.text")

        class Meta:
            app_label = _APP

    # This really is importable by a worker. If it were accidentally claimed,
    # its attempt/status change in Ox would fail the ordinary-queue assertion.
    if with_ox:
        task = import_module("django.tasks").task
        globals()["_ordinary"] = task(backend="default", queue_name=_ORDINARY)(_ordinary)
    return Entry


def _worker(root: Path, stage: str) -> None:
    _configure(root)
    from django_cryptic_fields.maintenance import dispatch, runner

    apply_row = runner._apply_row
    encrypt = AESGCMBackend.encrypt
    remaining = import_module("django_ox.timeouts").remaining

    def provider_encrypt(self, plaintext):
        if stage == "before":
            (root / "before.ready").touch()
            Event().wait()
        if stage == "timeout":
            (root / "timeout.ready").write_text(json.dumps(remaining()))
            # Representative synchronous I/O that doesn't return to Python
            # until *after* the watchdog must recycle this process.
            sleep(180)
        return encrypt(self, plaintext)

    def committed_row(*args, **kwargs):
        result = apply_row(*args, **kwargs)
        if stage == "after":
            (root / "after.ready").touch()
            Event().wait()
        return result

    def worker_error(*args, **kwargs):
        (root / "worker-error.ready").touch()
        raise RuntimeError(_SYNTHETIC_ERROR)

    raw_failure = (
        patch.object(dispatch, "process_batch", worker_error)
        if stage == "worker-error"
        else nullcontext()
    )
    backend, queue = ("default", _WRONG_QUEUE) if stage == "wrong-route" else (_BACKEND, _QUEUE)
    with (
        patch.object(AESGCMBackend, "encrypt", provider_encrypt),
        patch.object(runner, "_apply_row", committed_row),
        raw_failure,
    ):
        execute_from_command_line(
            [
                "manage.py",
                "ox_worker",
                "--database",
                _USING,
                "--backend",
                backend,
                "--queues",
                queue,
                "--concurrency",
                "1",
                "--interval",
                "0.1",
                "--batch",
            ]
        )


@contextmanager
def _worker_process(root: Path, stage: str):
    log_path = root / f"{stage}.log"
    with log_path.open("wb") as log:
        process = subprocess.Popen(
            [sys.executable, "-I", __file__, "worker", str(root), stage],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
    try:
        yield process
    except Exception as exc:
        raise AssertionError(
            f"{exc}\nox_worker ({stage}) output:\n{log_path.read_text()[-6000:]}"
        ) from exc
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)


def _ready(root: Path, stage: str, process) -> None:
    marker = root / f"{stage}.ready"
    deadline = monotonic() + 20
    while monotonic() < deadline:
        if marker.exists() and (stage != "timeout" or marker.stat().st_size > 0):
            return
        if process.poll() is not None:
            raise AssertionError(
                f"ox_worker exited before the {stage} boundary: {process.returncode}"
            )
        sleep(0.05)
    raise AssertionError(f"ox_worker did not reach the {stage} boundary.")


def _drain(root: Path, stage="normal") -> None:
    with _worker_process(root, stage) as worker:
        assert worker.wait(timeout=20) == 0, "Worker did not drain the selected queue."


def _command(**options):
    output = StringIO()
    call_command(
        "crypto_rewrap_enqueue", database=_USING, executor="django-tasks", stdout=output, **options
    )
    return tuple(json.loads(line) for line in output.getvalue().splitlines())


def _job_options(entry, job_id):
    return {
        "model": entry._meta.label,
        "field": "secret",
        "from_key": "aes_256_gcm:fixture:1",
        "to_key": "aes_256_gcm:fixture:2",
        "job_id": str(job_id),
        "batch_size": 1,
        "max_in_flight": 1,
        "rate_limit": 100,
    }


def _reconcile(expected_published):
    (report,) = _command(reconcile=True)
    assert report == {
        "reserved": expected_published,
        "published": expected_published,
        "publication_uncertain": 0,
    }


def _row(entry):
    with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=_old):
        pk = entry.objects.create(secret=_VALUE).pk
    return pk, _ciphertext(entry, pk)


def _ciphertext(entry, pk):
    db = connections[_USING]
    table = db.ops.quote_name(entry._meta.db_table)
    with db.cursor() as cursor:
        cursor.execute(f'SELECT "secret" FROM {table} WHERE "id" = %s', [pk])
        return bytes(cursor.fetchone()[0])


def _db_now():
    with connections[_USING].cursor() as cursor:
        cursor.execute("SELECT pg_catalog.clock_timestamp()")
        return cursor.fetchone()[0]


def _age_lost_attempt(job_id, attempt):
    from django_cryptic_fields.maintenance.models import MigrationDispatch, MigrationLease

    # Deterministically cross only this fixture's DB-clock cooldowns, after
    # its process is known dead. Real workers still perform all transitions.
    past = _db_now() - timedelta(seconds=1)
    assert MigrationLease.objects.filter(job_id=job_id).update(expires_at=past) == 1
    assert MigrationDispatch.objects.filter(pk=job_id).update(next_dispatch_at=past) == 1
    if attempt.locked_at is not None:
        # Ox requires a deadline from this exact lease, not from a previous
        # worker. Age both fields in this one disposable row.
        assert (
            type(attempt)
            .objects.filter(pk=attempt.pk)
            .update(locked_at=past - timedelta(seconds=1), lease_expires_at=past)
            == 1
        )


def _task_rows(ox_tasks, job_id):
    rows = list(ox_tasks.filter(args__1=str(job_id)))
    for row in rows:
        assert row.backend_name == _BACKEND and row.queue_name == _QUEUE
        assert row.args[:2] == [_USING, str(job_id)] and len(row.args) == 3 and not row.kwargs
        assert str(UUID(row.args[2])) == row.args[2]
        assert row.max_attempts == 1 and row.attempts <= 1
        assert row.return_value is None
        assert _VALUE not in json.dumps(row.errors)
        assert _SYNTHETIC_ERROR not in json.dumps(row.errors)
    return rows


def _new_delivery(ox_tasks, job_id, *previous_ids):
    known = {str(identifier) for identifier in previous_ids}
    (delivery,) = (row for row in _task_rows(ox_tasks, job_id) if str(row.pk) not in known)
    return delivery


def _replay(attempt, *args, wrong_route=False):
    resolve_task_path = import_module("django_ox.results").resolve_task_path
    task = resolve_task_path(attempt.task_path)
    if wrong_route:
        task = task.using(backend="default", queue_name=_WRONG_QUEUE)
    return task.enqueue(*(args or attempt.args)).id


def _check_ordinary(ox_tasks, ordinary_id):
    ordinary = ox_tasks.get(pk=ordinary_id)
    assert ordinary.status == "READY" and ordinary.attempts == 0


def _refusal_controls(entry, ox_tasks):
    from django.conf import settings
    from django.db import router

    from django_cryptic_fields.maintenance.models import MigrationJob

    t = unittest.TestCase()

    def expect_refusal(pattern, using=_USING):
        stdout = StringIO()
        with t.assertRaisesRegex(CommandError, pattern) as refusal:
            call_command(
                "crypto_rewrap_enqueue",
                database=using,
                executor="django-tasks",
                stdout=stdout,
                **_job_options(entry, uuid4()),
            )
        assert _SYNTHETIC_ERROR not in str(refusal.exception)
        assert not stdout.getvalue()
        assert not MigrationJob.objects.exists() and not ox_tasks.exists()

    for backend in ("immediate.ImmediateBackend", "dummy.DummyBackend"):
        tasks = deepcopy(settings.TASKS)
        tasks[_BACKEND]["BACKEND"] = f"django.tasks.backends.{backend}"
        with override_settings(TASKS=tasks):
            expect_refusal("dedicated OxBackend")

    expect_refusal("configured DCF Tasks database alias", using="wrong_command_alias")
    with override_settings(DCF_MIGRATION_TASKS_QUEUE="wrong_queue"):
        expect_refusal("exactly one DCF queue")
    for queues in ([], [_ORDINARY, _QUEUE]):
        tasks = deepcopy(settings.TASKS)
        tasks["default"]["QUEUES"] = queues
        with override_settings(TASKS=tasks):
            expect_refusal("Reserve the physical DCF queue")
    with patch.object(router, "db_for_write", return_value="other_router_alias"):
        expect_refusal("Route OxTask writes")
    with patch.object(router, "db_for_write", side_effect=RuntimeError(_SYNTHETIC_ERROR)):
        expect_refusal("backend could not be loaded")

    for option in ({"MAX_ATTEMPTS": 2}, {"TASK_TIMEOUTS": {_QUEUE: None}}):
        tasks = deepcopy(settings.TASKS)
        tasks[_BACKEND]["OPTIONS"].update(option)
        with override_settings(TASKS=tasks):
            expect_refusal("MAX_ATTEMPTS=1, TASK_TIMEOUT=70, TASK_TIMEOUT_GRACE=20")
    print("Verified 10 backend, alias, queue and policy refusals without ledger or Ox writes.")


def _worker_loss(root, entry, ox_tasks, ordinary_id):
    from django_cryptic_fields.maintenance import dispatch, runner
    from django_cryptic_fields.maintenance.models import MigrationDispatch, MigrationLease
    from django_cryptic_fields.maintenance.row import RowOutcome, inspect_row

    job_id = uuid4()
    pk, original = _row(entry)
    src, dst = "aes_256_gcm:fixture:1", "aes_256_gcm:fixture:2"
    spec = runner.make_spec(
        using=_USING, model_label=entry._meta.label, field_name="secret", source=src, target=dst
    )
    backend_type = import_module("django_ox.backend").OxBackend
    enqueue = backend_type.enqueue_many
    output = StringIO()
    visible_reservations = []

    def committed_publish_with_unknown_outcome(self, task, calls):
        # Separate real PostgreSQL session: intent must be visible before
        # publication, not only to the publisher's own connection.
        observer = connections[_USING].copy()
        table = observer.ops.quote_name(cast(Any, MigrationDispatch)._meta.db_table)
        try:
            with observer.cursor() as cursor:
                cursor.execute(
                    f'SELECT "publication_id" FROM {table} WHERE "job_id" = %s',
                    [job_id],
                )
                visible_reservations.append(cursor.fetchone())
        finally:
            observer.close()
        enqueue(self, task, calls)
        raise RuntimeError(_SYNTHETIC_ERROR)

    t = unittest.TestCase()
    with (
        patch.object(backend_type, "enqueue_many", committed_publish_with_unknown_outcome),
        t.assertLogs("django_cryptic_fields.maintenance.django_tasks", level="WARNING") as logs,
        t.assertRaisesRegex(CommandError, "Publication uncertain") as error,
    ):
        call_command(
            "crypto_rewrap_enqueue",
            database=_USING,
            executor="django-tasks",
            stdout=output,
            **_job_options(entry, job_id),
        )
    report, publication = map(json.loads, output.getvalue().splitlines())
    assert report["job_id"] == str(job_id)
    assert publication == {"reserved": 1, "published": 0, "publication_uncertain": 1}
    assert _SYNTHETIC_ERROR not in str(error.exception) + "\n".join(logs.output)
    (first,) = _task_rows(ox_tasks, job_id)
    assert first.status == "READY"
    assert visible_reservations == [(UUID(first.args[2]),)]
    _reconcile(0)

    wrong_queue_id = _replay(first, wrong_route=True)
    _drain(root, "wrong-route")
    wrong_queue = ox_tasks.get(pk=wrong_queue_id)
    assert wrong_queue.queue_name == _WRONG_QUEUE and wrong_queue.backend_name == "default"
    assert wrong_queue.status == "SUCCESSFUL" and wrong_queue.attempts == 1
    assert runner.status(_USING, job_id).scanned == 0
    assert MigrationDispatch.objects.get(pk=job_id).publication_id == UUID(first.args[2])
    wrong_queue.delete()

    # The default (Celery) executor is a real second durable job. It must
    # not acquire a slot while the Tasks lane owns the one shared slot.
    celery_job = dispatch.enqueue_job(spec, limits=dispatch.DispatchLimits(rate_limit=1)).job_id
    assert dispatch.reserve_publications(_USING) == ()
    assert not dispatch.process_batch(_USING, job_id, UUID(first.args[2]))
    assert MigrationDispatch.objects.get(pk=job_id).publication_id == UUID(first.args[2])

    with _worker_process(root, "before") as worker:
        _ready(root, "before", worker)
        (first,) = _task_rows(ox_tasks, job_id)
        assert first.status == "RUNNING" and first.attempts == 1
        lease = MigrationLease.objects.get(pk=1)
        assert lease.job_id == job_id and lease.expires_at is not None
        assert lease.next_start_at is not None
        # Both timestamps came from the same reservation: the established
        # 120s lease and the slower active Celery plan's one-row/sec pace.
        assert lease.expires_at - lease.next_start_at == timedelta(seconds=119)
        assert dispatch.reserve_publications(_USING) == ()
        assert _ciphertext(entry, pk) == original
        worker.kill()
        assert worker.wait(timeout=5) == -signal.SIGKILL
    assert runner.status(_USING, job_id).scanned == 0
    _reconcile(0)
    _age_lost_attempt(job_id, first)
    # A Celery reconciler must not rotate an expired Django Tasks generation.
    assert dispatch.reserve_publications(_USING) == ()
    assert MigrationDispatch.objects.get(pk=job_id).attempts == 1
    _reconcile(1)
    second = _new_delivery(ox_tasks, job_id, first.pk)
    assert second.args[2] != first.args[2]
    with _worker_process(root, "after") as worker:
        _ready(root, "after", worker)
        first.refresh_from_db()
        second.refresh_from_db()
        assert first.status == "LOST" and first.attempts == 1
        assert second.status == "RUNNING" and second.attempts == 1
        report = runner.status(_USING, job_id)
        assert report.scanned == report.migrated == 1
        assert MigrationLease.objects.get(pk=1).job_id == job_id
        committed = _ciphertext(entry, pk)
        assert committed != original
        worker.kill()
        assert worker.wait(timeout=5) == -signal.SIGKILL

    _age_lost_attempt(job_id, second)
    # Both actual payloads are replayed through the real queue, before
    # reconciliation. Neither old generation is allowed to act or release
    # the dead worker's durable maintenance claim.
    replay_ids = [_replay(first), _replay(second)]
    _drain(root)
    assert ox_tasks.filter(pk__in=replay_ids, status="SUCCESSFUL", attempts=1).count() == 2
    assert runner.status(_USING, job_id).migrated == 1
    assert _ciphertext(entry, pk) == committed
    assert MigrationLease.objects.get(pk=1).job_id == job_id

    # Retire the completed descriptor without letting its follow-up scan
    # jump ahead of the older waiting Celery job's one global slot.
    _reconcile(0)
    (celery_publication,) = dispatch.reserve_publications(_USING)
    assert celery_publication.job_id == celery_job
    # Reverse transport fence: send a valid Celery generation to an actual
    # Django Tasks worker, then accept the same generation on its owner lane.
    wrong_lane = _replay(first, _USING, str(celery_job), str(celery_publication.batch_id))
    _drain(root)
    assert ox_tasks.get(pk=wrong_lane).status == "SUCCESSFUL"
    assert runner.status(_USING, celery_job).scanned == 0
    assert dispatch.process_batch(_USING, celery_job, celery_publication.batch_id)
    assert runner.status(_USING, celery_job).already_target == 1

    # Reconciliation advances to a fresh descriptor for scan exhaustion,
    # not a fictional second migration of the already committed value.
    _reconcile(1)
    _drain(root)
    third = _new_delivery(ox_tasks, job_id, first.pk, second.pk, *replay_ids)
    assert third.status == "SUCCESSFUL" and third.args[2] not in (first.args[2], second.args[2])
    report = runner.status(_USING, job_id)
    assert report.state == "scan_finished" and report.scanned == report.migrated == 1
    assert _ciphertext(entry, pk) == committed
    assert (
        inspect_row(spec, pk) == RowOutcome.ALREADY_TARGET
        and entry.objects.get(pk=pk).secret == _VALUE
    )
    failure_id = _replay(first)
    _drain(root, "worker-error")
    assert (root / "worker-error.ready").exists()
    failure = ox_tasks.get(pk=failure_id)
    assert failure.status == "FAILED" and failure.attempts == 1 and failure.return_value is None
    assert failure.errors and _SYNTHETIC_ERROR not in json.dumps(failure.errors)
    assert _SYNTHETIC_ERROR not in (root / "worker-error.log").read_text()
    assert _ciphertext(entry, pk) == committed
    _check_ordinary(ox_tasks, ordinary_id)
    print(
        "Verified uncertain enqueue, both SIGKILL boundaries, FIFO, "
        "executor and physical-queue fences, and worker error redaction."
    )


def _watchdog(root, entry, ox_tasks, ordinary_id):
    from django_cryptic_fields.maintenance import runner
    from django_cryptic_fields.maintenance.models import MigrationLease

    pk, original = _row(entry)
    job_id = uuid4()
    _command(**_job_options(entry, job_id))
    (attempt,) = _task_rows(ox_tasks, job_id)
    with _worker_process(root, "timeout") as worker:
        _ready(root, "timeout", worker)
        remaining = json.loads((root / "timeout.ready").read_text())
        assert 50 < remaining <= 70, "The real worker did not arm the approved timeout."
        started = monotonic()
        assert worker.wait(timeout=115) == 75, "A stuck task did not recycle its worker."
        wall_time = monotonic() - started
    (attempt,) = _task_rows(ox_tasks, job_id)
    assert attempt.status == "FAILED" and attempt.attempts == 1
    assert any(error["exception_class_path"].endswith(".TaskTimeout") for error in attempt.errors)
    lease = MigrationLease.objects.get(pk=1)
    assert lease.job_id == job_id and lease.expires_at > _db_now()
    assert runner.status(_USING, job_id).scanned == 0 and _ciphertext(entry, pk) == original
    _reconcile(0)
    _age_lost_attempt(job_id, attempt)
    _reconcile(1)
    _drain(root)
    attempt.refresh_from_db()
    second = _new_delivery(ox_tasks, job_id, attempt.pk)
    assert attempt.status == "FAILED" and attempt.attempts == 1
    assert second.status == "SUCCESSFUL" and second.args[2] != attempt.args[2]
    report = runner.status(_USING, job_id)
    assert report.scanned == report.migrated == 1 and _ciphertext(entry, pk) != original
    assert entry.objects.get(pk=pk).secret == _VALUE
    _reconcile(1)
    _drain(root)
    assert runner.status(_USING, job_id).state == "scan_finished"
    _check_ordinary(ox_tasks, ordinary_id)
    print(
        f"Verified worker watchdog recycled in {wall_time:.1f}s before DCF lease expiry, "
        "with one attempt and durable recovery."
    )


@contextmanager
def _fixture(root: Path, *, with_ox: bool = True):
    entry = _configure(root, with_ox=with_ox)
    from django_cryptic_fields.maintenance.models import MigrationJob

    db = connections[_USING]
    with db.cursor() as cursor:
        cursor.execute("SELECT current_database(), current_user, inet_server_port()")
        assert cursor.fetchone() == (_DATABASE, _DATABASE, 5432), "Not disposable PostgreSQL"
    apps = ("dcf_maintenance", "django_ox") if with_ox else ("dcf_maintenance",)
    with redirect_stdout(StringIO()):
        for app in apps:
            call_command("migrate", app, database=_USING, interactive=False, verbosity=0)
    with db.schema_editor() as editor:
        editor.create_model(entry)
    fixture_jobs = MigrationJob.objects.filter(model_label=entry._meta.label_lower)
    try:
        yield entry, fixture_jobs
    finally:
        with db.schema_editor() as editor:
            editor.delete_model(entry)
        fixture_jobs.delete()
        MigrationExecutor(db).migrate([(app, None) for app in apps])
        db.close()


def _live(root: Path):
    with _fixture(root) as (entry, fixture_jobs):
        ox_tasks = import_module("django_ox.models").OxTask._default_manager
        _refusal_controls(entry, ox_tasks)
        ordinary_id = globals()["_ordinary"].enqueue().id
        _worker_loss(root, entry, ox_tasks, ordinary_id)
        entry.objects.all().delete()
        fixture_jobs.delete()
        _watchdog(root, entry, ox_tasks, ordinary_id)


def _unsupported(root: Path):
    from django.apps import apps

    assert django.VERSION[:2] == (5, 2) and find_spec("django_ox") is None
    import_module("django_cryptic_fields.maintenance.django_tasks")
    assert not apps.ready and "django.tasks" not in sys.modules
    assert "django_ox" not in sys.modules and "django_tasks" not in sys.modules
    with _fixture(root, with_ox=False) as (entry, fixture_jobs):
        stdout = StringIO()
        with unittest.TestCase().assertRaisesRegex(CommandError, "requires stable Django 6"):
            call_command(
                "crypto_rewrap_enqueue",
                database=_USING,
                executor="django-tasks",
                stdout=stdout,
                **_job_options(entry, uuid4()),
            )
        assert not stdout.getvalue() and not fixture_jobs.exists()
    print("Django 5.2 has no Ox or Tasks import; explicit Tasks command refused before scheduling.")


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "worker":
        _worker(Path(sys.argv[2]), sys.argv[3])
    elif mode in {"live", "unsupported"}:
        with tempfile.TemporaryDirectory(prefix="dcf-e3-django-tasks-") as directory:
            if mode == "unsupported":
                _unsupported(Path(directory))
            else:
                _live(Path(directory))
                print(
                    "Django Tasks PostgreSQL/ox_worker loss, replay, isolation "
                    "and deadline contract passed"
                )
    else:
        raise SystemExit("Expected live, unsupported or worker.")
