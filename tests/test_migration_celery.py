"""Installed-wheel contract for opt-in Celery using a disposable real broker.

Ordinary discovery exercises only import safety in a child interpreter. The
explicit live mode uses PostgreSQL, Redis and an isolated prefork worker. It
kills only children belonging to that worker, never an ambient worker.
"""

from __future__ import annotations

import base64
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from io import StringIO
from pathlib import Path
from time import monotonic, sleep
from unittest.mock import patch
from uuid import UUID, uuid4

import django
from django.apps import AppConfig
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connections, models
from django.db.migrations.executor import MigrationExecutor
from django.test import override_settings
from django.utils import timezone

from django_cryptic_fields import (
    AESGCMBackend,
    EncryptedTextField,
    EnvelopeBackend,
    EnvelopeSuite,
    KeyringSnapshot,
    RouteIdentity,
)

_APP_LABEL = "dcf_e1_celery_fixture"
_MAINTENANCE = "django_cryptic_fields.maintenance.apps.MaintenanceConfig"
_PG_DB = "dcf_fields_ci"
_SOURCE = RouteIdentity(EnvelopeSuite.AES_256_GCM, "fixture", 1)
_TARGET = RouteIdentity(EnvelopeSuite.AES_256_GCM, "fixture", 2)
celery_app = None


def _envelope(active, policy, purpose):
    return EnvelopeBackend(
        policy_id=policy,
        purpose=purpose,
        keyring=KeyringSnapshot(active=active, routes={_SOURCE: "old", _TARGET: "new"}),
        backends={"old": AESGCMBackend(bytes(range(32))), "new": AESGCMBackend(b"x" * 32)},
    )


def _old(policy, purpose):
    return _envelope(_SOURCE, policy, purpose)


def _new(policy, purpose):
    return _envelope(_TARGET, policy, purpose)


def _port(name):
    port = int(os.environ[name])
    if not 1024 <= port <= 65535:
        raise ValueError("Expected disposable loopback fixture port.")
    return port


def _configure(root: Path, queue: str):
    from celery import Celery
    from django.conf import settings
    from kombu import Exchange, Queue

    from django_cryptic_fields.maintenance.celery import BATCH_TASK, register_migration_tasks

    global celery_app
    redis_url = f"redis://127.0.0.1:{_port('DCF_TEST_CELERY_REDIS_PORT')}/14"

    class FixtureApp(AppConfig):
        name = _APP_LABEL
        path = str(root)

    settings.configure(
        DATABASES={
            "default": {
                "ENGINE": "django.db.backends.postgresql",
                "HOST": "127.0.0.1",
                "PORT": _port("DCF_TEST_POSTGRES_PORT"),
                "NAME": _PG_DB,
                "USER": _PG_DB,
                "PASSWORD": "temporary-dcf-ci-only",
                "OPTIONS": {"connect_timeout": 5},
            }
        },
        INSTALLED_APPS=[FixtureApp(_APP_LABEL, sys.modules[__name__]), _MAINTENANCE],
        MIGRATION_MODULES={_APP_LABEL: None},
        DEFAULT_AUTO_FIELD="django.db.models.AutoField",
        USE_TZ=True,
        DCF_FIELD_ENVELOPE_RESOLVER=_new,
        DCF_MIGRATION_CELERY_APP="__main__.celery_app",
        DCF_MIGRATION_CELERY_DATABASE="default",
        DCF_MIGRATION_CELERY_QUEUE=queue,
    )
    django.setup()

    class Entry(models.Model):
        secret = EncryptedTextField(policy="fixture", purpose="celery.text")

        class Meta:
            app_label = _APP_LABEL

    app = Celery("dcf-e1-fixture", broker=redis_url, backend=redis_url)
    shared = Exchange("fixture-shared", type="topic")
    general = f"{queue}-ordinary-app"
    route = {"exchange": shared.name, "routing_key": "maintenance"}
    app.conf.update(
        task_queues=[Queue(queue, shared, routing_key="maintenance"), Queue(general, shared, "#")],
        task_routes={"*": {"queue": general, **route}},
        task_annotations={BATCH_TASK: route},
        broker_transport_options={"global_keyprefix": f"{queue}:"},
        accept_content=["json"],
        worker_prefetch_multiplier=1,
        # The adapter's per-task guarantees must override these defaults.
        task_ignore_result=False,
        task_store_errors_even_if_ignored=True,
        task_acks_late=False,
        task_retry_on_worker_lost=True,
        task_reject_on_worker_lost=True,
        result_extended=True,
    )
    register_migration_tasks(app)
    celery_app = app
    return app, Entry, redis_url


def _wait(predicate, description, timeout=18):
    deadline = monotonic() + timeout
    while monotonic() < deadline:
        if result := predicate():
            return result
        sleep(0.05)
    raise AssertionError(f"Timed out waiting for {description}.")


def _live_worker(root: Path, queue: str) -> None:
    app, _, _ = _configure(root, queue)

    from django_cryptic_fields.maintenance import dispatch

    original = AESGCMBackend.encrypt

    def stop_after_encrypt(self, plaintext):
        output = original(self, plaintext)
        request = root / "kill-before-commit"
        if request.exists():
            request.rename(root / "killed-before-commit")
            os.kill(os.getpid(), signal.SIGKILL)
        return output

    process_batch = dispatch.process_batch

    def stop_after_process(*args, **kwargs):
        accepted = process_batch(*args, **kwargs)
        request = root / "kill-after-commit"
        if accepted and request.exists():
            request.rename(root / "killed-after-commit")
            os.kill(os.getpid(), signal.SIGKILL)
        with (root / "handled").open("a") as out:
            out.write("accepted\n" if accepted else "stale\n")
        return accepted

    with (
        patch.object(AESGCMBackend, "encrypt", stop_after_encrypt),
        patch.object(dispatch, "process_batch", stop_after_process),
    ):
        app.worker_main(
            [
                "worker",
                "--pool=prefork",
                "--concurrency=1",
                "--prefetch-multiplier=1",
                "--queues",
                queue,
                "--hostname",
                f"{queue}@localhost",
                "--without-gossip",
                "--without-mingle",
                "--without-heartbeat",
                "--loglevel=INFO",
            ]
        )


def _contract() -> None:
    import celery
    from celery import Celery
    from kombu import Queue

    from django_cryptic_fields.maintenance import celery as adapter

    global celery_app
    _configure_contract_settings()
    with (
        Celery("first", broker="memory://", set_as_current=False) as one,
        Celery("second", broker="memory://", set_as_current=False) as two,
    ):
        adapter.register_migration_tasks(one)
        adapter.register_migration_tasks(one)
        assert adapter.BATCH_TASK not in two.tasks
        task = one.tasks[adapter.BATCH_TASK]
        assert task.serializer == "json" and task.acks_late and task.ignore_result
        assert not task.store_errors_even_if_ignored and not task.retry_on_worker_lost
        assert not task.reject_on_worker_lost and task.max_retries == 0
        assert task.time_limit == 90 and task.soft_time_limit == 70
        assert task.queue == "crypto_maintenance"
        assert one.conf.task_default_queue == "celery"
        two.conf.accept_content = ["json", "pickle"]
        with unittest.TestCase().assertRaisesRegex(adapter.CeleryMigrationError, "only JSON"):
            adapter.register_migration_tasks(two)
        assert adapter.BATCH_TASK not in two.tasks
        two.conf.accept_content = ("application/json",)
        celery_app = one
        one.conf.accept_content = ["pickle"]
        with unittest.TestCase().assertRaisesRegex(adapter.CeleryMigrationError, "only JSON"):
            adapter.check_publisher("default")
        one.conf.accept_content = ["json"]
        # Malformed deliveries cannot import or invoke the database worker.
        before = "django_cryptic_fields.maintenance.dispatch" in sys.modules
        for args in (
            (),
            ("default", uuid4(), uuid4()),
            ("default", str(uuid4()).upper(), str(uuid4())),
            ("wrong", str(uuid4()), str(uuid4())),
            ("default", "x" * 500, str(uuid4())),
        ):
            assert task.run(*args) is None
        assert task.run(using="default") is None
        assert ("django_cryptic_fields.maintenance.dispatch" in sys.modules) == before

        @two.task(name=adapter.BATCH_TASK, shared=False, lazy=False)
        def existing():
            return None

        try:
            adapter.register_migration_tasks(two)
        except adapter.CeleryMigrationError:
            assert two.tasks[adapter.BATCH_TASK] is existing
        else:
            raise AssertionError("Conflicting task replaced silently")
    with Celery("declared", broker="memory://", set_as_current=False) as declared:
        declared.conf.task_create_missing_queues = False
        declared.conf.task_queues = [Queue("ordinary-app", alias="crypto_maintenance")]
        with unittest.TestCase().assertRaisesRegex(adapter.CeleryMigrationError, "not an alias"):
            adapter.register_migration_tasks(declared)
        with (
            override_settings(DCF_MIGRATION_CELERY_QUEUE="missing-queue"),
            unittest.TestCase().assertRaisesRegex(adapter.CeleryMigrationError, "Declare"),
        ):
            adapter.register_migration_tasks(declared)
    assert celery.version_info[:2] == (5, 7)


def _configure_contract_settings() -> None:
    from django.conf import settings

    settings.configure(
        DCF_MIGRATION_CELERY_DATABASE="default",
        DCF_MIGRATION_CELERY_APP="__main__.celery_app",
    )


def _live(root: Path) -> None:
    from redis import Redis

    from django_cryptic_fields.maintenance import celery as adapter

    queue = f"dcf_e1_{uuid4().hex}"
    app, entry, url = _configure(root, queue)
    from django_cryptic_fields.maintenance.dispatch import Publication
    from django_cryptic_fields.maintenance.models import MigrationDispatch, MigrationLease

    broker = Redis.from_url(url, socket_timeout=5)
    assert broker.ping()
    queue_key, unacked_key = (f"{queue}:{key}" for key in (queue, "unacked"))
    general = f"{queue}-ordinary-app"
    general_key = f"{queue}:{general}"
    with app.connection_for_write() as connection:
        app.amqp.queues[general](connection.default_channel).declare()
    db = connections["default"]
    assert db.settings_dict["HOST"] == "127.0.0.1"
    with db.cursor() as cursor:
        cursor.execute("SELECT current_database(), current_user, inet_server_port()")
        assert cursor.fetchone() == (_PG_DB, _PG_DB, 5432), "Not disposable PostgreSQL fixture"
    with redirect_stdout(StringIO()):
        call_command(
            "migrate", "dcf_maintenance", database="default", verbosity=0, interactive=False
        )
    with db.schema_editor() as editor:
        editor.create_model(entry)
    worker = None
    try:
        job_id = uuid4()
        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=_old):
            original = entry.objects.create(secret="SYNTHETIC-E1-PLAINTEXT").pk
        output = StringIO()
        send = app.send_task

        def publish_then_fail(*args, **kwargs):
            send(*args, **kwargs)
            raise RuntimeError("SYNTHETIC-TRANSPORT-SECRET")

        with (
            patch.object(app, "send_task", publish_then_fail),
            unittest.TestCase().assertLogs(adapter.__name__, level="WARNING") as logs,
        ):
            try:
                call_command(
                    "crypto_rewrap_enqueue",
                    database="default",
                    model=f"{_APP_LABEL}.Entry",
                    field="secret",
                    from_key="aes_256_gcm:fixture:1",
                    to_key="aes_256_gcm:fixture:2",
                    batch_size=1,
                    rate_limit=100,
                    job_id=str(job_id),
                    stdout=output,
                )
            except CommandError as exc:
                assert "Publication uncertain" in str(exc)
                assert "SYNTHETIC-TRANSPORT-SECRET" not in str(exc)
            else:
                raise AssertionError("The publish result should be uncertain")
        assert "SYNTHETIC-TRANSPORT-SECRET" not in "\n".join(logs.output)
        emitted = [json.loads(line) for line in output.getvalue().splitlines()]
        assert emitted[0]["job_id"] == str(job_id)
        assert emitted[1] == {"reserved": 1, "published": 0, "publication_uncertain": 1}
        assert adapter.reconcile("default").reserved == 0

        def capture():
            raw = broker.lindex(queue_key, -1)
            assert isinstance(raw, bytes)
            envelope = json.loads(raw)
            assert envelope["content-type"] == "application/json"
            assert envelope["headers"]["task"] == adapter.BATCH_TASK
            args, kwargs, _ = json.loads(base64.b64decode(envelope["body"]))
            assert args[:2] == ["default", str(job_id)] and len(args) == 3 and not kwargs
            assert b"SYNTHETIC" not in raw
            return raw, args[2], envelope["headers"]["id"]

        first, first_generation, first_task_id = capture()
        assert not broker.llen(general_key), "Catch-all route escaped the DCF queue."
        assert str(MigrationDispatch.objects.get(pk=job_id).publication_id) == first_generation
        (root / "kill-before-commit").touch()
        with (root / "worker.log").open("wb") as log:
            worker = subprocess.Popen(
                [sys.executable, "-I", __file__, "worker", str(root), queue],
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        _wait(lambda: (root / "killed-before-commit").exists(), "first worker child crash")
        _wait(lambda: not broker.llen(queue_key) and not broker.hlen(unacked_key), "late ack")
        _wait(lambda: "WorkerLostError" in (root / "worker.log").read_text(), "lost child")
        job = MigrationDispatch.objects.get(pk=job_id).job
        assert job.scanned == job.migrated == 0
        assert MigrationLease.objects.get(pk=1).job_id == job_id
        assert adapter.reconcile("default").reserved == 0

        # Advance only this disposable lease and descriptor to exercise the
        # real recovery logic without waiting through its production cooldown.
        past = timezone.now() - timedelta(seconds=1)
        MigrationLease.objects.filter(pk=1, job_id=job_id).update(expires_at=past)
        MigrationDispatch.objects.filter(pk=job_id).update(next_dispatch_at=past)
        (root / "kill-after-commit").touch()
        # Record the exact second delivery at publish; Redis may hand it
        # directly to a worker already blocked on BRPOP.
        outgoing = []

        def capture_publish(*args, **kwargs):
            result = send(*args, **kwargs)
            outgoing.append((kwargs["args"], result.id))
            return result

        with patch.object(app, "send_task", capture_publish):
            assert adapter.reconcile("default").published == 1
        [(second_args, second_task_id)] = outgoing
        assert second_args[:2] == ("default", str(job_id))
        assert second_args[2] != first_generation

        _wait(lambda: (root / "killed-after-commit").exists(), "second worker child crash")
        _wait(
            lambda: not broker.llen(queue_key) and not broker.hlen(unacked_key), "post-commit ack"
        )
        job.refresh_from_db()
        assert job.scanned == job.migrated == 1
        assert entry.objects.get(pk=original).secret == "SYNTHETIC-E1-PLAINTEXT"
        # Replay the original and the post-commit generation into a real
        # worker. Neither delivery may consume rows or alter the checkpoint.
        broker.lpush(queue_key, first)
        adapter._publish(app, queue, Publication("default", job_id, UUID(second_args[2])))
        _wait(
            lambda: (
                (root / "handled").exists() and (root / "handled").read_text().count("stale") == 2
            ),
            "both stale deliveries",
        )
        _wait(lambda: not broker.hlen(unacked_key), "duplicate ack")
        job.refresh_from_db()
        assert job.scanned == job.migrated == 1
        assert not broker.exists(
            f"celery-task-meta-{first_task_id}", f"celery-task-meta-{second_task_id}"
        )
        assert adapter.reconcile("default").published == 1
        _wait(
            lambda: MigrationDispatch.objects.get(pk=job_id).job.state == "scan_finished",
            "final scan exhaustion",
        )
        job.refresh_from_db()
        assert job.scanned == job.migrated == 1
        assert not broker.llen(general_key), "Catch-all route escaped the DCF queue."
    finally:
        if worker is not None:
            worker.terminate()
            try:
                worker.wait(timeout=12)
            except subprocess.TimeoutExpired:
                os.killpg(worker.pid, signal.SIGKILL)
                worker.wait(timeout=5)
        with db.schema_editor() as editor:
            editor.delete_model(entry)
        MigrationExecutor(db).migrate([("dcf_maintenance", None)])
        db.close()
        broker.close()
        app.close()


class CeleryImportContract(unittest.TestCase):
    def test_import_neither_loads_celery_nor_initializes_django(self):
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-c",
                (
                    "import sys; from django.apps import apps; "
                    "import django_cryptic_fields.maintenance.celery; "
                    "assert 'celery' not in sys.modules and not apps.ready"
                ),
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "contract":
        _contract()
        print("Celery explicit-registration contract passed")
    elif mode == "unsupported":
        from importlib.util import find_spec

        from django_cryptic_fields.maintenance.celery import CeleryMigrationError, check_publisher

        assert sys.version_info[:2] == (3, 15) and find_spec("celery") is None
        _configure_contract_settings()
        with unittest.TestCase().assertRaisesRegex(CeleryMigrationError, "Python 3.10–3.14"):
            check_publisher("default")
        print("Celery extra refused on Python 3.15 with base wheel intact")
    elif mode == "worker":
        # Set up Django before importing the optional dispatch models.
        # The worker process builds and registers exactly its own app.
        _live_worker(Path(sys.argv[2]), sys.argv[3])
    elif mode == "live":
        with tempfile.TemporaryDirectory(prefix="dcf-live-celery-") as directory:
            _live(Path(directory))
        print("Celery PostgreSQL/Redis prefork publish/ack/worker-loss contract passed")
    else:
        raise SystemExit("Expected contract, live, unsupported or worker.")
