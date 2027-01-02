"""Broker-independent durable dispatch contracts on disposable PostgreSQL."""

from __future__ import annotations

import os
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from datetime import timedelta
from io import StringIO
from unittest.mock import patch
from uuid import uuid4

import django
from django.apps import AppConfig
from django.core.management import call_command
from django.db import connections, models
from django.db.migrations.exceptions import IrreversibleError
from django.db.migrations.executor import MigrationExecutor
from django.test import override_settings

from django_cryptic_fields import (
    AESGCMBackend,
    ConfigurationError,
    EncryptedTextField,
    EnvelopeBackend,
    EnvelopeSuite,
    KeyringSnapshot,
    RouteIdentity,
)

_APP = "dcf_e1_dispatch_contract"
_LEDGER = "dcf_maintenance"
_CONFIG = "django_cryptic_fields.maintenance.apps.MaintenanceConfig"
_PG_DB = "dcf_fields_ci"
_PG_PASSWORD = "temporary-dcf-ci-only"
_SOURCE = RouteIdentity(EnvelopeSuite.AES_256_GCM, "fixture", 1)
_TARGET = RouteIdentity(EnvelopeSuite.AES_256_GCM, "fixture", 2)


class _WorkerLost(BaseException):
    """Simulate disappearance before post-task finalization."""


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


def _models():
    class Entry(models.Model):
        id = models.CharField(max_length=100, primary_key=True)
        secret = EncryptedTextField(policy="fixture", purpose="dispatch.text")

        class Meta:
            app_label = _APP

    return Entry


def _components():
    # Keep ordinary discovery independent of configured Django settings.
    from django_cryptic_fields.maintenance import dispatch, runner
    from django_cryptic_fields.maintenance.models import (
        MigrationDispatch,
        MigrationJob,
        MigrationLease,
    )

    return dispatch, runner, MigrationDispatch, MigrationJob, MigrationLease


class _DispatchContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.entry = _models()
        with connections["default"].schema_editor() as editor:
            editor.create_model(cls.entry)

    @classmethod
    def tearDownClass(cls):
        with connections["default"].schema_editor() as editor:
            editor.delete_model(cls.entry)
        super().tearDownClass()

    def setUp(self):
        _, _, _, job, lease = _components()
        lease.objects.using("default").update(
            job_id=None,
            token=None,
            expires_at=None,
            next_start_at=None,
        )
        job.objects.using("default").all().delete()
        self.entry.objects.using("default").all().delete()

    def _source(self, count):
        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=_old):
            for i in range(count):
                self.entry.objects.using("default").create(
                    pk=f"private-fixture-{i}", secret="synthetic source"
                )

    def _spec(self, using="default"):
        _, runner, _, _, _ = _components()
        return runner.make_spec(
            using=using,
            model_label=self.entry._meta.label,
            field_name="secret",
            source="aes_256_gcm:fixture:1",
            target="aes_256_gcm:fixture:2",
        )

    def _enqueue(self, using="default", *, batch=2, rate=100, cap=2, job_id=None, executor=None):
        dispatch, _, _, _, _ = _components()
        limits = dispatch.DispatchLimits(
            batch_size=batch, rate_limit=rate, max_duration=10, max_in_flight=cap
        )
        return dispatch.enqueue_job(
            self._spec(using),
            limits=limits,
            job_id=job_id,
            executor=dispatch.DispatchExecutor.CELERY if executor is None else executor,
        ).job_id

    @staticmethod
    def _process(publication, using=None):
        dispatch, _, _, _, _ = _components()
        return dispatch.process_batch(
            publication.using if using is None else using, publication.job_id, publication.batch_id
        )

    @staticmethod
    def _age(job_id, *, worker=False):
        _, runner, schedule, _, lease = _components()
        past = runner._db_now("default") - timedelta(seconds=1)
        schedule.objects.using("default").filter(pk=job_id).update(next_dispatch_at=past)
        if worker:
            lease.objects.using("default").filter(job_id=job_id).update(expires_at=past)

    def test_multiple_dispatchers_only_publish_two_globally_and_no_table_queue(self):
        dispatch, _, schedule, job, _ = _components()
        self._source(20)
        jobs = {self._enqueue() for _ in range(8)}
        barrier = threading.Barrier(6, timeout=5)

        def parallel(_):
            try:
                barrier.wait()
                return dispatch.reserve_publications("default")
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=6) as pool:
            issued = [item for work in pool.map(parallel, range(6)) for item in work]
        self.assertEqual(len(issued), 2)
        self.assertEqual(len({item.batch_id for item in issued}), 2)
        self.assertEqual(len({item.job_id for item in issued} & jobs), 2)
        self.assertEqual(schedule.objects.filter(batch_start_scanned__isnull=False).count(), 2)
        self.assertFalse(job.objects.exclude(scanned=0).exists())
        self.assertTrue(all(not dispatch.reserve_publications("default") for _ in range(10)))
        self.assertNotIn("celery", sys.modules)

    def test_fair_fifo_releases_completed_slot_and_invalidates_duplicate(self):
        dispatch, runner, _, _, _ = _components()
        self._source(5)
        first, second = (self._enqueue(cap=1) for _ in range(2))
        (one,) = dispatch.reserve_publications("default")
        self.assertEqual(one.job_id, first)
        self.assertTrue(self._process(one))
        self.assertFalse(self._process(one))
        self.assertEqual(runner.status("default", first).scanned, 2)
        self.assertEqual(dispatch.reserve_publications("default")[0].job_id, second)

    def test_publish_unknown_is_reconciled_without_consuming_old_delivery(self):
        dispatch, runner, schedule, _, _ = _components()
        self._source(3)
        job_id = self._enqueue()
        (unknown,) = dispatch.reserve_publications("default")
        self.assertEqual(dispatch.reserve_publications("default"), ())
        self._age(job_id)
        (current,) = dispatch.reserve_publications("default")
        self.assertNotEqual(unknown.batch_id, current.batch_id)
        self.assertFalse(self._process(unknown))
        self.assertEqual(schedule.objects.get(pk=job_id).attempts, 2)
        self.assertTrue(self._process(current))
        self.assertFalse(self._process(current))
        self.assertEqual(runner.status("default", job_id).scanned, 2)

    def test_lost_worker_before_write_and_after_one_atomic_checkpoint(self):
        dispatch, runner, schedule, job, _ = _components()
        self._source(5)
        job_id = self._enqueue()
        (first,) = dispatch.reserve_publications("default")
        with (
            patch.object(runner, "_apply_row", side_effect=_WorkerLost),
            self.assertRaises(_WorkerLost),
        ):
            self._process(first)
        self.assertFalse(self._process(first))
        self.assertEqual(job.objects.get(pk=job_id).scanned, 0)
        self.assertEqual(dispatch.reserve_publications("default"), ())
        self._age(job_id, worker=True)
        (second,) = dispatch.reserve_publications("default")
        apply_row = runner._apply_row

        def committed_then_lost(*args):
            apply_row(*args)
            raise _WorkerLost

        with (
            patch.object(runner, "_apply_row", committed_then_lost),
            self.assertRaises(_WorkerLost),
        ):
            self._process(second)
        state = job.objects.get(pk=job_id)
        self.assertEqual((state.scanned, state.migrated, state.cursor), (1, 1, "private-fixture-0"))
        self.assertEqual(schedule.objects.get(pk=job_id).batch_start_scanned, 0)
        self._age(job_id, worker=True)
        (third,) = dispatch.reserve_publications("default")
        self.assertFalse(self._process(first))
        self.assertFalse(self._process(second))
        self.assertTrue(self._process(third))
        state = job.objects.get(pk=job_id)
        self.assertEqual((state.scanned, state.migrated, state.cursor), (2, 2, "private-fixture-1"))
        self.assertIsNone(schedule.objects.get(pk=job_id).batch_start_scanned)
        self.assertTrue(self._process(dispatch.reserve_publications("default")[0]))
        self.assertEqual(runner.status("default", job_id).scanned, 4)

    def test_short_valid_slice_makes_progress_and_releases_capacity_to_waiting_job(self):
        dispatch, runner, schedule, jobs, _ = _components()
        self._source(3)
        limits = dispatch.DispatchLimits(
            batch_size=3, rate_limit=4, max_duration=1, max_in_flight=1
        )
        primary = dispatch.enqueue_job(self._spec(), limits=limits).job_id
        waiting = dispatch.enqueue_job(self._spec(), limits=limits).job_id
        epoch = runner._db_now("default")
        elapsed = 0.0
        encrypt, decrypt = AESGCMBackend.encrypt, AESGCMBackend.decrypt
        calls = []

        def sleep(seconds):
            nonlocal elapsed
            elapsed += seconds

        def scalar(fn, name):
            def run(backend, value):
                calls.append((name, 1))
                sleep(0.39)
                return fn(backend, value)

            return run

        def batch(fn, name):
            def run(backend, values):
                calls.append((name, len(values)))
                sleep(0.39)
                return [fn(backend, value) for value in values]

            return run

        with (
            patch.object(
                AESGCMBackend, "decrypt_many", batch(decrypt, "batch decrypt"), create=True
            ),
            patch.object(
                AESGCMBackend, "encrypt_many", batch(encrypt, "batch encrypt"), create=True
            ),
            patch.object(AESGCMBackend, "decrypt", scalar(decrypt, "scalar decrypt")),
            patch.object(AESGCMBackend, "encrypt", scalar(encrypt, "scalar encrypt")),
            patch.object(runner, "_db_now", lambda _: epoch + timedelta(seconds=elapsed)),
            patch.object(runner, "monotonic", lambda: elapsed),
            patch.object(dispatch, "monotonic", lambda: elapsed),
            patch.object(runner, "sleep", sleep),
        ):
            (publication,) = dispatch.reserve_publications("default")
            self.assertEqual(publication.job_id, primary)
            self.assertTrue(self._process(publication))
            self.assertFalse(self._process(publication))
            self.assertEqual(jobs.objects.get(pk=primary).scanned, 1)
            self.assertEqual(jobs.objects.get(pk=primary).cursor, "private-fixture-0")
            self.assertIsNone(schedule.objects.get(pk=primary).batch_start_scanned)
            self.assertEqual(schedule.objects.get(pk=primary).attempts, 0)
            self.assertEqual(dispatch.reserve_publications("default")[0].job_id, waiting)
            self.assertEqual(calls[:2], [("scalar decrypt", 1), ("scalar encrypt", 1)])
            self.assertFalse(any(name.startswith("batch") for name, _ in calls))

    def test_native_deadline_fallback_releases_waiting_capacity_on_next_generation(self):
        dispatch, runner, schedule, jobs, _ = _components()
        self._source(3)
        limits = dispatch.DispatchLimits(
            batch_size=3, rate_limit=4, max_duration=3, max_in_flight=1
        )
        primary = dispatch.enqueue_job(self._spec(), limits=limits).job_id
        waiting = dispatch.enqueue_job(self._spec(), limits=limits).job_id
        epoch = runner._db_now("default")
        elapsed = 0.0
        encrypt, decrypt = AESGCMBackend.encrypt, AESGCMBackend.decrypt
        calls = []

        def sleep(seconds):
            nonlocal elapsed
            elapsed += seconds

        def scalar(fn, name):
            def run(backend, value):
                calls.append((name, 1))
                sleep(0.39)
                return fn(backend, value)

            return run

        def batch(fn, name, latency):
            def run(backend, values):
                calls.append((name, len(values)))
                sleep(latency)
                return [fn(backend, value) for value in values]

            return run

        with (
            patch.object(
                AESGCMBackend, "decrypt_many", batch(decrypt, "batch decrypt", 2.9), create=True
            ),
            patch.object(
                AESGCMBackend, "encrypt_many", batch(encrypt, "batch encrypt", 0.39), create=True
            ),
            patch.object(AESGCMBackend, "decrypt", scalar(decrypt, "scalar decrypt")),
            patch.object(AESGCMBackend, "encrypt", scalar(encrypt, "scalar encrypt")),
            patch.object(runner, "_db_now", lambda _: epoch + timedelta(seconds=elapsed)),
            patch.object(runner, "monotonic", lambda: elapsed),
            patch.object(dispatch, "monotonic", lambda: elapsed),
            patch.object(runner, "sleep", sleep),
        ):
            (first,) = dispatch.reserve_publications("default")
            self.assertEqual(first.job_id, primary)
            self.assertTrue(self._process(first))
            self.assertFalse(self._process(first))
            report = runner.status("default", primary)
            self.assertEqual(
                (report.state, report.last_error, report.scanned), ("ready", "window_deadline", 0)
            )
            plan = schedule.objects.get(pk=primary)
            self.assertEqual((plan.batch_start_scanned, plan.attempts), (0, 1))
            self.assertEqual(calls, [("batch decrypt", 2)])
            elapsed += 1800  # Durable publication cooldown, not wall-clock sleep.
            calls.clear()
            (second,) = dispatch.reserve_publications("default")
            self.assertEqual(second.job_id, primary)
            self.assertNotEqual(second.batch_id, first.batch_id)
            self.assertFalse(self._process(first))
            self.assertTrue(self._process(second))
            self.assertEqual(jobs.objects.get(pk=primary).scanned, 3)
            self.assertIsNone(schedule.objects.get(pk=primary).batch_start_scanned)
            self.assertEqual(schedule.objects.get(pk=primary).attempts, 0)
            self.assertEqual(calls, [("scalar decrypt", 1), ("scalar encrypt", 1)] * 3)
            self.assertEqual(dispatch.reserve_publications("default")[0].job_id, waiting)

    def test_lost_native_window_with_zero_checkpoint_recovers_by_scalar_new_claim(self):
        dispatch, runner, schedule, jobs, _ = _components()
        self._source(3)
        job_id = self._enqueue(batch=3)
        (old,) = dispatch.reserve_publications("default")
        decrypt, encrypt = AESGCMBackend.decrypt, AESGCMBackend.encrypt
        calls = []

        def batch(fn, name):
            def run(backend, values):
                calls.append((name, len(values)))
                return [fn(backend, value) for value in values]

            return run

        def scalar(fn, name):
            def run(backend, value):
                calls.append((name, 1))
                return fn(backend, value)

            return run

        with (
            patch.object(
                AESGCMBackend, "decrypt_many", batch(decrypt, "batch decrypt"), create=True
            ),
            patch.object(
                AESGCMBackend, "encrypt_many", batch(encrypt, "batch encrypt"), create=True
            ),
            patch.object(AESGCMBackend, "decrypt", scalar(decrypt, "scalar decrypt")),
            patch.object(AESGCMBackend, "encrypt", scalar(encrypt, "scalar encrypt")),
        ):
            with (
                patch.object(runner, "_apply_row", side_effect=_WorkerLost),
                self.assertRaises(_WorkerLost),
            ):
                self._process(old)
            self.assertEqual(calls, [("batch decrypt", 3), ("batch encrypt", 3)])
            self.assertEqual(jobs.objects.get(pk=job_id).scanned, 0)
            self._age(job_id, worker=True)
            (fresh,) = dispatch.reserve_publications("default")
            self.assertEqual(schedule.objects.get(pk=job_id).attempts, 2)
            self.assertFalse(self._process(old))
            calls.clear()
            self.assertTrue(self._process(fresh))
            self.assertEqual(calls, [("scalar decrypt", 1), ("scalar encrypt", 1)] * 3)
            self.assertEqual(jobs.objects.get(pk=job_id).scanned, 3)

    def test_lost_native_window_recovers_only_the_original_publication_remainder(self):
        dispatch, runner, schedule, job, _ = _components()
        self._source(5)
        job_id = self._enqueue(batch=3)
        (old,) = dispatch.reserve_publications("default")
        write_sizes = []
        apply_row = runner._apply_row

        def decrypt(backend, values):
            return [backend.decrypt(value) for value in values]

        def encrypt(backend, values):
            write_sizes.append(len(values))
            return [backend.encrypt(value) for value in values]

        def committed_then_lost(*args, **kwargs):
            apply_row(*args, **kwargs)
            raise _WorkerLost

        def first_storage():
            with connections["default"].cursor() as cur:
                table = connections["default"].ops.quote_name(self.entry._meta.db_table)
                cur.execute(f"SELECT secret FROM {table} WHERE id = %s", ["private-fixture-0"])
                return bytes(cur.fetchone()[0])

        with (
            patch.object(AESGCMBackend, "decrypt_many", decrypt, create=True),
            patch.object(AESGCMBackend, "encrypt_many", encrypt, create=True),
        ):
            with (
                patch.object(runner, "_apply_row", committed_then_lost),
                self.assertRaises(_WorkerLost),
            ):
                self._process(old)
            first = first_storage()
            self.assertEqual(job.objects.get(pk=job_id).scanned, 1)
            self.assertEqual(schedule.objects.get(pk=job_id).batch_start_scanned, 0)
            self._age(job_id, worker=True)
            (recovered,) = dispatch.reserve_publications("default")
            self.assertFalse(self._process(old))
            self.assertTrue(self._process(recovered))
            self.assertFalse(self._process(recovered))
            self.assertEqual(first_storage(), first)
            self.assertEqual(write_sizes, [3, 2])
            self.assertEqual(runner.status("default", job_id).scanned, 3)
            self.assertIsNone(schedule.objects.get(pk=job_id).batch_start_scanned)

    def test_final_checkpoint_survives_exhausted_attempt_and_does_not_repeat(self):
        dispatch, runner, schedule, _, _ = _components()
        self._source(2)
        job_id = self._enqueue(batch=1)
        for _ in range(4):
            self.assertEqual(len(dispatch.reserve_publications("default")), 1)
            self._age(job_id)
        (fifth,) = dispatch.reserve_publications("default")
        apply_row = runner._apply_row

        def committed_then_lost(*args):
            apply_row(*args)
            raise _WorkerLost

        with (
            patch.object(runner, "_apply_row", committed_then_lost),
            self.assertRaises(_WorkerLost),
        ):
            self._process(fifth)
        self.assertEqual(schedule.objects.get(pk=job_id).attempts, 5)
        self._age(job_id, worker=True)
        (next_batch,) = dispatch.reserve_publications("default")
        self.assertNotEqual(next_batch.batch_id, fifth.batch_id)
        self.assertEqual(schedule.objects.get(pk=job_id).attempts, 1)
        self.assertEqual(runner.status("default", job_id).scanned, 1)
        self.assertTrue(self._process(next_batch))
        self.assertEqual(runner.status("default", job_id).scanned, 2)

    def test_publication_attempts_exhaust_durably_and_resume_fences_every_old_id(self):
        dispatch, runner, schedule, _, _ = _components()
        job_id = self._enqueue()
        issued = []
        for attempt in range(1, 6):
            (publication,) = dispatch.reserve_publications("default")
            issued.append(publication)
            self.assertEqual(schedule.objects.get(pk=job_id).attempts, attempt)
            self.assertEqual(dispatch.reserve_publications("default"), ())
            self._age(job_id)
        self.assertEqual(dispatch.reserve_publications("default"), ())
        report = runner.status("default", job_id)
        self.assertEqual((report.state, report.last_error), ("paused", "dispatch_exhausted"))
        self.assertTrue(all(not self._process(publication) for publication in issued))
        self.assertEqual(dispatch.reserve_publications("default"), ())
        self.assertEqual(dispatch.resume_job("default", job_id).state, "ready")
        (fresh,) = dispatch.reserve_publications("default")
        self.assertNotIn(fresh.batch_id, {item.batch_id for item in issued})
        self.assertTrue(self._process(fresh))
        self.assertEqual(runner.status("default", job_id).state, "scan_finished")

    def test_dispatch_exhaustion_stops_new_batches_but_allows_pending_recovery(self):
        dispatch, runner, schedule, _, _ = _components()
        first, second, waiting = (self._enqueue() for _ in range(3))
        publications = dispatch.reserve_publications("default")
        self.assertEqual({item.job_id for item in publications}, {first, second})
        for _ in range(4):
            self._age(first)
            (current,) = dispatch.reserve_publications("default")
            self.assertEqual(current.job_id, first)
        self._age(first)
        self.assertEqual(dispatch.reserve_publications("default"), ())
        self.assertEqual(runner.status("default", first).last_error, "dispatch_exhausted")
        self.assertIsNone(schedule.objects.get(pk=waiting).batch_start_scanned)
        self._age(second)
        (pending,) = dispatch.reserve_publications("default")
        self.assertEqual(pending.job_id, second)
        self.assertTrue(self._process(pending))
        self.assertEqual(dispatch.reserve_publications("default"), ())
        self.assertEqual(runner.cancel("default", first).state, "cancelled")
        (next_job,) = dispatch.reserve_publications("default")
        self.assertEqual(next_job.job_id, waiting)
        self.assertTrue(self._process(next_job))
        self.assertEqual(runner.status("default", waiting).state, "scan_finished")

    def test_busy_delivered_generation_refunds_attempt_while_holder_drains(self):
        dispatch, runner, schedule, _, _ = _components()
        self._source(3)
        first, second = (self._enqueue() for _ in range(2))
        held, waiting = dispatch.reserve_publications("default")
        self.assertEqual((held.job_id, waiting.job_id), (first, second))
        entered, release = threading.Event(), threading.Event()
        apply_row = runner._apply_row

        def blocked(*args):
            entered.set()
            if not release.wait(5):
                raise AssertionError("test supervisor did not release provider")
            return apply_row(*args)

        def worker():
            try:
                return self._process(held)
            finally:
                connections.close_all()

        with patch.object(runner, "_apply_row", blocked), ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(worker)
            try:
                self.assertTrue(entered.wait(5))
                self._age(second)
                self.assertEqual(dispatch.reserve_publications("default"), ())
                self.assertFalse(self._process(waiting))
                self.assertFalse(self._process(waiting))
                plan = schedule.objects.get(pk=second)
                self.assertEqual((plan.batch_start_scanned, plan.attempts), (0, 0))
                self.assertEqual(runner.status("default", second).scanned, 0)
            finally:
                release.set()
            self.assertTrue(future.result(timeout=5))
        refreshed = {p.job_id: p for p in dispatch.reserve_publications("default")}[second]
        self.assertNotEqual(refreshed.batch_id, waiting.batch_id)
        self.assertTrue(self._process(refreshed))

    def test_pause_resume_cannot_reactivate_old_claim_or_generation(self):
        dispatch, runner, schedule, _, _ = _components()
        self._source(3)
        job_id = self._enqueue(cap=1)
        (first,) = dispatch.reserve_publications("default")
        entered, release = threading.Event(), threading.Event()
        encrypt = EnvelopeBackend.encrypt

        def blocked(self, *args, **kwargs):
            entered.set()
            if not release.wait(5):
                raise AssertionError("test supervisor did not release provider")
            return encrypt(self, *args, **kwargs)

        def worker():
            try:
                return self._process(first)
            finally:
                connections.close_all()

        with patch.object(EnvelopeBackend, "encrypt", blocked), ThreadPoolExecutor(1) as pool:
            future = pool.submit(worker)
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual(runner.pause("default", job_id).state, "paused")
                self.assertEqual(dispatch.resume_job("default", job_id).state, "ready")
                self.assertEqual(dispatch.reserve_publications("default"), ())
                self.assertIsNotNone(schedule.objects.get(pk=job_id).batch_start_scanned)
                self.assertFalse(self._process(first))
            finally:
                release.set()
            self.assertTrue(future.result(timeout=5))
        self.assertEqual(runner.status("default", job_id).scanned, 0)
        (current,) = dispatch.reserve_publications("default")
        self.assertNotEqual(current.batch_id, first.batch_id)
        self.assertTrue(self._process(current))
        self.assertEqual(runner.status("default", job_id).migrated, 2)

    def test_busy_sync_cannot_overlap_background_and_alias_cannot_steal(self):
        dispatch, runner, schedule, _, _ = _components()
        self._source(1)
        sync_id = runner.create_job(self._spec()).job_id
        sync, _ = runner._claim("default", sync_id)
        self.assertIsNotNone(sync)
        with self.assertRaisesRegex(runner.MigrationRunnerError, "synchronous"):
            self._enqueue()
        runner._finish("default", sync, runner.JobState.READY)
        job_id = self._enqueue(cap=1)
        (original,) = dispatch.reserve_publications("default")
        self.assertEqual(dispatch.reserve_publications("writer"), ())
        self.assertFalse(self._process(original, using="writer"))
        self.assertEqual(schedule.objects.get(pk=job_id).publication_id, original.batch_id)
        with self.assertRaisesRegex(runner.MigrationRunnerError, "is scheduled"):
            runner.run_job("default", job_id)
        with self.assertRaisesRegex(runner.MigrationRunnerError, "Pause background"):
            runner.run_job("default", sync_id)
        with self.assertRaisesRegex(runner.MigrationRunnerError, "not scheduled"):
            dispatch.resume_job("default", sync_id)
        self.assertTrue(self._process(original))
        self.assertEqual(runner.pause("default", job_id).state, "paused")
        with self.assertRaisesRegex(runner.MigrationRunnerError, "background migration"):
            runner.resume("default", job_id)
        self.assertEqual(runner.status("default", job_id).state, "paused")
        self.assertEqual(runner.cancel("default", job_id).state, "cancelled")
        self.assertFalse(self._process(original))
        self.assertEqual(runner.run_job("default", sync_id).state, "scan_finished")

    def test_global_shared_pacing_uses_slowest_active_plan_and_cap(self):
        dispatch, runner, _, _, lease = _components()
        self._source(1)
        fast = self._enqueue(rate=100, cap=2)
        self._enqueue(rate=1, cap=1)
        (first,) = dispatch.reserve_publications("default")
        self.assertEqual(first.job_id, fast)
        clock = runner._db_now("default")
        with patch.object(runner, "_db_now", return_value=clock):
            self.assertTrue(self._process(first))
        self.assertEqual(lease.objects.get(pk=1).next_start_at - clock, timedelta(seconds=1))

    def test_plan_is_immutable_and_permanent_provider_failure_requires_operator_resume(self):
        dispatch, runner, _, job, _ = _components()
        self._source(2)
        idempotency_key = uuid4()
        self.assertEqual(self._enqueue(job_id=idempotency_key), idempotency_key)
        self.assertEqual(self._enqueue(job_id=idempotency_key), idempotency_key)
        with self.assertRaisesRegex(runner.MigrationRunnerError, "already fixed"):
            self._enqueue(job_id=idempotency_key, batch=3)
        self.assertEqual(job.objects.count(), 1)
        (original,) = dispatch.reserve_publications("default")
        with patch.object(
            runner, "_validate_spec", side_effect=ConfigurationError("secret fixture")
        ):
            self.assertTrue(self._process(original))
        report = runner.status("default", idempotency_key)
        self.assertEqual(
            (report.state, report.last_error, report.scanned), ("paused", "configuration", 0)
        )
        self.assertEqual(dispatch.reserve_publications("default"), ())
        self.assertEqual(self._enqueue(job_id=idempotency_key), idempotency_key)
        self.assertEqual(dispatch.reserve_publications("default"), ())
        unrelated = self._enqueue()
        self.assertEqual(dispatch.reserve_publications("default")[0].job_id, unrelated)
        runner.cancel("default", unrelated)
        dispatch.resume_job("default", idempotency_key)
        (fresh,) = dispatch.reserve_publications("default")
        self.assertFalse(self._process(original))
        self.assertTrue(self._process(fresh))
        self.assertEqual(runner.status("default", idempotency_key).migrated, 2)

    def test_expired_worker_failure_cannot_pause_or_consume_new_generation(self):
        dispatch, runner, schedule, _, _ = _components()
        self._source(2)
        job_id = self._enqueue()
        (stale,) = dispatch.reserve_publications("default")
        entered, release = threading.Event(), threading.Event()

        def late_failure(*args):
            entered.set()
            if not release.wait(5):
                raise AssertionError("test supervisor did not release expired provider")
            raise ConfigurationError("private app exception")

        def worker():
            try:
                return self._process(stale)
            finally:
                connections.close_all()

        with (
            patch.object(runner, "_apply_row", late_failure),
            ThreadPoolExecutor(1) as pool,
        ):
            future = pool.submit(worker)
            try:
                self.assertTrue(entered.wait(5))
                self._age(job_id, worker=True)
                self.assertEqual(dispatch.reserve_publications("writer"), ())
                (current,) = dispatch.reserve_publications("default")
                self.assertNotEqual(current.batch_id, stale.batch_id)
                self.assertEqual(runner.status("default", job_id).state, "ready")
            finally:
                release.set()
            self.assertTrue(future.result(timeout=5))
        report = runner.status("default", job_id)
        self.assertEqual((report.state, report.last_error, report.scanned), ("ready", None, 0))
        self.assertEqual(schedule.objects.get(pk=job_id).publication_id, current.batch_id)
        self.assertTrue(self._process(current))
        self.assertEqual(runner.status("default", job_id).migrated, 2)

    def test_adopting_expired_sync_job_fences_old_finish_and_preserves_checkpoint(self):
        dispatch, runner, schedule, jobs, lease = _components()
        self._source(3)
        job_id = runner.create_job(self._spec()).job_id
        entered, release = threading.Event(), threading.Event()
        apply_row = runner._apply_row
        calls = 0

        def partial_then_fail(*args):
            nonlocal calls
            calls += 1
            if calls == 1:
                # Commit a real first-row replacement and checkpoint, then
                # strand the old worker during its next attempt.
                return apply_row(*args)
            entered.set()
            if not release.wait(5):
                raise AssertionError("test supervisor did not release expired sync worker")
            raise ConfigurationError("private app exception")

        def worker():
            try:
                return runner.run_job("default", job_id, limits=runner.RunLimits(2, 100, 10))
            finally:
                connections.close_all()

        with (
            patch.object(runner, "_apply_row", partial_then_fail),
            ThreadPoolExecutor(1) as pool,
        ):
            future = pool.submit(worker)
            try:
                self.assertTrue(entered.wait(5))
                checkpoint = jobs.objects.get(pk=job_id)
                self.assertEqual((checkpoint.state, checkpoint.scanned), ("running", 1))
                old_clock = lease.objects.get(pk=1).next_start_at
                lease.objects.filter(job_id=job_id).update(
                    expires_at=runner._db_now("default") - timedelta(seconds=1)
                )
                self.assertEqual(self._enqueue(job_id=job_id), job_id)
                self.assertEqual(lease.objects.get(pk=1).next_start_at, old_clock)
                (current,) = dispatch.reserve_publications("default")
                self.assertEqual(schedule.objects.get(pk=job_id).batch_start_scanned, 1)
            finally:
                release.set()
            returned = future.result(timeout=5)
        self.assertEqual(
            (returned.state, returned.last_error, returned.scanned), ("ready", None, 1)
        )
        self.assertEqual(schedule.objects.get(pk=job_id).publication_id, current.batch_id)
        self.assertTrue(self._process(current))
        self.assertEqual(runner.status("default", job_id).migrated, 3)

    def test_executor_ownership_fences_publication_claim_and_resume(self):
        dispatch, runner, schedule, _, lease = _components()
        ox = dispatch.DispatchExecutor.DJANGO_TASKS
        self._source(2)
        job_id = self._enqueue(executor=ox)
        self.assertEqual(self._enqueue(job_id=job_id, executor=ox), job_id)
        with self.assertRaisesRegex(runner.MigrationRunnerError, "executor is already fixed"):
            self._enqueue(job_id=job_id)
        self.assertEqual(dispatch.reserve_publications("default"), ())
        (delivery,) = dispatch.reserve_publications("default", executor=ox)
        plan = schedule.objects.get(pk=job_id)
        self.assertEqual((plan.attempts, plan.publication_id), (1, delivery.batch_id))
        self.assertFalse(self._process(delivery))
        plan.refresh_from_db()
        self.assertEqual((plan.attempts, plan.publication_id), (1, delivery.batch_id))
        self.assertIsNone(lease.objects.get(pk=1).job_id)

        runner.pause("default", job_id)
        with self.assertRaisesRegex(runner.MigrationRunnerError, "existing background executor"):
            dispatch.resume_job("default", job_id)
        self.assertEqual(runner.status("default", job_id).state, "paused")
        dispatch.resume_job("default", job_id, executor=ox)
        (current,) = dispatch.reserve_publications("default", executor=ox)
        self.assertNotEqual(current.batch_id, delivery.batch_id)
        self.assertFalse(dispatch.process_batch("default", job_id, delivery.batch_id, executor=ox))
        self.assertTrue(dispatch.process_batch("default", job_id, current.batch_id, executor=ox))
        self.assertEqual(runner.status("default", job_id).scanned, 2)

    def test_mixed_executors_share_capacity_pacing_and_exhaustion(self):
        dispatch, runner, schedule, _, lease = _components()
        ox = dispatch.DispatchExecutor.DJANGO_TASKS
        self._source(3)
        celery_id = self._enqueue(batch=1, cap=2, rate=100)
        ox_id = self._enqueue(cap=1, rate=10, executor=ox)
        (one,) = dispatch.reserve_publications("default")
        self.assertEqual(one.job_id, celery_id)
        self.assertFalse(dispatch.reserve_publications("default", executor=ox))
        clock = runner._db_now("default")
        with patch.object(runner, "_db_now", return_value=clock):
            self.assertTrue(self._process(one))
        self.assertEqual(lease.objects.get(pk=1).next_start_at - clock, timedelta(milliseconds=100))

        (two,) = dispatch.reserve_publications("default", executor=ox)
        self.assertEqual(two.job_id, ox_id)
        self.assertFalse(dispatch.reserve_publications("default"))
        for _ in range(4):
            self._age(ox_id)
            self.assertFalse(dispatch.reserve_publications("default"))
            self.assertEqual(len(dispatch.reserve_publications("default", executor=ox)), 1)
        self._age(ox_id)
        self.assertFalse(dispatch.reserve_publications("default", executor=ox))
        self.assertEqual(runner.status("default", ox_id).last_error, "dispatch_exhausted")
        self.assertIsNone(schedule.objects.get(pk=ox_id).batch_start_scanned)
        self.assertFalse(dispatch.reserve_publications("default"))
        runner.cancel("default", ox_id)
        self.assertEqual(dispatch.reserve_publications("default")[0].job_id, celery_id)

    def test_mixed_timers_do_not_jump_the_global_fifo_window(self):
        dispatch, runner, schedule, _, _ = _components()
        ox = dispatch.DispatchExecutor.DJANGO_TASKS
        self._source(3)
        ox_id = self._enqueue(batch=1, cap=1, executor=ox)
        celery_id = self._enqueue(batch=1, cap=1)
        now = runner._db_now("default")
        schedule.objects.filter(pk=ox_id).update(next_dispatch_at=now - timedelta(seconds=2))
        schedule.objects.filter(pk=celery_id).update(next_dispatch_at=now - timedelta(seconds=1))

        # A staggered faster Celery timer cannot repeatedly admit newer work
        # while the earlier Ox dispatcher is temporarily absent.
        self.assertFalse(dispatch.reserve_publications("default"))
        (first,) = dispatch.reserve_publications("default", executor=ox)
        self.assertEqual(first.job_id, ox_id)
        self.assertTrue(dispatch.process_batch("default", ox_id, first.batch_id, executor=ox))
        self.assertEqual(runner.status("default", ox_id).scanned, 1)

        # After the earlier slice advances, the waiting Celery job is first.
        self.assertFalse(dispatch.reserve_publications("default", executor=ox))
        (second,) = dispatch.reserve_publications("default")
        self.assertEqual(second.job_id, celery_id)
        self.assertTrue(self._process(second))
        self.assertEqual(runner.status("default", celery_id).scanned, 1)

    def test_model_routed_upgrade_keeps_celery_generation_and_refuses_ox_rollback(self):
        dispatch, _, schedule, _, _ = _components()
        ox = dispatch.DispatchExecutor.DJANGO_TASKS
        previous = (_LEDGER, "0002_background_dispatch")
        current = (_LEDGER, "0003_dispatch_executor")
        connection = connections["default"]
        job_id = self._enqueue()
        (delivery,) = dispatch.reserve_publications("default")

        class LedgerMigrationRouter:
            def allow_migrate(self, db, app_label, model_name=None, **hints):
                if app_label != _LEDGER:
                    return None
                historical_model = hints.get("model")
                # This is the same allowlist decision for both forward and
                # reverse model DDL, including Django's historical-model hint.
                return (
                    db == "default"
                    and model_name in {"migrationjob", "migrationlease", "migrationdispatch"}
                    and historical_model is not None
                    and historical_model._meta.model_name == model_name
                )

        with override_settings(DATABASE_ROUTERS=[LedgerMigrationRouter()]):
            MigrationExecutor(connection).migrate([previous])
            MigrationExecutor(connection).migrate([current])
            plan = schedule.objects.get(pk=job_id)
            self.assertEqual(
                (plan.executor, plan.attempts, plan.publication_id),
                ("celery", 1, delivery.batch_id),
            )
            ox_id = self._enqueue(executor=ox)
            try:
                with self.assertRaisesRegex(IrreversibleError, "persisted executor ownership"):
                    MigrationExecutor(connection).migrate([previous])
                self.assertEqual(schedule.objects.get(pk=ox_id).executor, ox)
                self.assertEqual(schedule.objects.get(pk=job_id).publication_id, delivery.batch_id)
            finally:
                # Restore a disposable fixture even if the regression allowed
                # an unexpected downgrade. Never erase production ownership.
                MigrationExecutor(connection).migrate([current])
                schedule.objects.filter(pk=ox_id).delete()

    def test_upgrade_preserves_partial_sync_checkpoint_lease_and_no_auto_schedule(self):
        dispatch, runner, schedule, _, lease = _components()
        self._source(2)
        job_id = uuid4()
        base = (_LEDGER, "0001_initial")
        latest = (_LEDGER, "0003_dispatch_executor")
        connection = connections["default"]
        executor = MigrationExecutor(connection)
        executor.migrate([base])
        try:
            historical = executor.loader.project_state([base]).apps
            old_jobs = historical.get_model(_LEDGER, "MigrationJob").objects.using("default")
            old_leases = historical.get_model(_LEDGER, "MigrationLease").objects.using("default")
            old_jobs.create(
                pk=job_id,
                database_alias="default",
                model_label=self.entry._meta.label_lower,
                field_name="secret",
                source_route="aes_256_gcm:fixture:1",
                target_route="aes_256_gcm:fixture:2",
                cursor="private-fixture-0",
                state="running",
                scanned=1,
                migrated=1,
            )
            previous_claim = uuid4()
            previous_clock = runner._db_now("default") - timedelta(minutes=5)
            old_leases.filter(pk=1).update(
                job_id=job_id,
                token=previous_claim,
                expires_at=previous_clock,
                next_start_at=previous_clock,
            )
        finally:
            MigrationExecutor(connection).migrate([latest])
        self.assertEqual(lease.objects.get(pk=1).token, previous_claim)
        self.assertEqual(lease.objects.get(pk=1).next_start_at, previous_clock)
        self.assertFalse(schedule.objects.exists())
        self.assertEqual(dispatch.reserve_publications("default"), ())
        resumed = runner.run_job("default", job_id)
        self.assertEqual(
            (resumed.state, resumed.scanned, resumed.migrated), ("scan_finished", 2, 2)
        )
        with redirect_stdout(StringIO()):
            call_command("makemigrations", _LEDGER, check=True, dry_run=True, verbosity=0)


def _run() -> int:
    from django.conf import settings

    port = int(os.environ["DCF_TEST_POSTGRES_PORT"])
    if not 1024 <= port <= 65535:
        raise ValueError("Expected disposable PostgreSQL fixture port.")
    config = {
        "ENGINE": "django.db.backends.postgresql",
        "HOST": "127.0.0.1",
        "PORT": port,
        "NAME": _PG_DB,
        "USER": _PG_DB,
        "PASSWORD": _PG_PASSWORD,
        "OPTIONS": {"connect_timeout": 5},
    }
    with tempfile.TemporaryDirectory(prefix="dcf-migration-dispatch-") as directory:

        class ContractApp(AppConfig):
            name = _APP
            path = directory

        settings.configure(
            DATABASES={"default": config.copy(), "writer": config.copy()},
            INSTALLED_APPS=[ContractApp(_APP, sys.modules[__name__]), _CONFIG],
            MIGRATION_MODULES={_APP: None},
            DEFAULT_AUTO_FIELD="django.db.models.AutoField",
            USE_TZ=True,
            DCF_FIELD_ENVELOPE_RESOLVER=_new,
        )
        django.setup()
        connection = connections["default"]
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_database(), current_user, inet_server_port()")
                if cursor.fetchone() != (_PG_DB, _PG_DB, 5432):
                    raise RuntimeError("Not the disposable PostgreSQL fixture.")
            with redirect_stdout(StringIO()):
                call_command("migrate", _LEDGER, database="default", verbosity=0, interactive=False)
            try:
                suite = unittest.defaultTestLoader.loadTestsFromTestCase(_DispatchContract)
                result = unittest.TextTestRunner(verbosity=2).run(suite)
                return int(
                    not result.testsRun
                    or not result.wasSuccessful()
                    or bool(result.skipped)
                    or bool(result.expectedFailures)
                )
            finally:
                _, _, plans, _, _ = _components()
                plans.objects.using("default").filter(executor="django-tasks").delete()
                MigrationExecutor(connection).migrate([(_LEDGER, None)])
        finally:
            connections.close_all()


def load_tests(_loader, _suite, _pattern):
    # This gate requires an explicit disposable PG server; no implicit setup.
    return unittest.TestSuite()


if __name__ == "__main__":
    if sys.argv[1:] != ["postgresql"]:
        raise SystemExit("Expected postgresql mode.")
    raise SystemExit(_run())
