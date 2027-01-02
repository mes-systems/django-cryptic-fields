"""Installed-wheel contract for the optional, synchronous DCF maintenance app.

The PostgreSQL run uses only a deliberately provisioned, disposable loopback
fixture. The ordinary suite subprocesses the no-database/SQLite refusal case.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, redirect_stdout
from datetime import timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import django
from django.apps import AppConfig
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connections, models, transaction
from django.db.migrations.executor import MigrationExecutor
from django.db.models.signals import post_save, pre_save
from django.test import override_settings

from django_cryptic_fields import (
    AESGCMBackend,
    EncryptedTextField,
    EnvelopeBackend,
    EnvelopeSuite,
    KeyringSnapshot,
    RetryableTransportError,
    RouteIdentity,
)

_APP = "dcf_e0_runner_contract"
_LEDGER = "dcf_maintenance"
_CONFIG = "django_cryptic_fields.maintenance.apps.MaintenanceConfig"
_PG_DB = "dcf_fields_ci"
_PG_PASSWORD = "temporary-dcf-ci-only"
_SOURCE = RouteIdentity(EnvelopeSuite.AES_256_GCM, "fixture", 1)
_TARGET = RouteIdentity(EnvelopeSuite.AES_256_GCM, "fixture", 2)
_LIMITS = {"batch_size": 2, "rate_limit": 100, "max_duration": "15s"}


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


def _models():
    class Entry(models.Model):
        id = models.CharField(max_length=100, primary_key=True)
        secret = EncryptedTextField(policy="fixture", purpose="runner.text", null=True)

        class Meta:
            app_label = _APP

    class UuidEntry(models.Model):
        id = models.UUIDField(primary_key=True)
        secret = EncryptedTextField(policy="fixture", purpose="runner.uuid")

        class Meta:
            app_label = _APP

    class LongKeyEntry(models.Model):
        id = models.TextField(primary_key=True)
        secret = EncryptedTextField(policy="fixture", purpose="runner.long_key")

        class Meta:
            app_label = _APP

    return Entry, UuidEntry, LongKeyEntry


def _spec(model):
    return {
        "model": model._meta.label,
        "field": "secret",
        "from_key": "aes_256_gcm:fixture:1",
        "to_key": "aes_256_gcm:fixture:2",
    }


def _command(alias="default", **options):
    output = StringIO()
    call_command("crypto_rewrap", database=alias, stdout=output, **options)
    return [json.loads(line) for line in output.getvalue().splitlines()]


def _raw(model, pk):
    connection = connections["default"]
    quote = connection.ops.quote_name
    # Fixed synthetic model metadata; never inspect a caller's database.
    with connection.cursor() as cursor:
        cursor.execute(
            f"SELECT {quote('secret')} FROM {quote(model._meta.db_table)} WHERE {quote('id')} = %s",
            [pk],
        )
        return bytes(cursor.fetchone()[0])


def _create_source(model, **values):
    with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=_old):
        return model.objects.using("default").create(**values)


def _types():
    # Keep ordinary discovery independent of configured Django settings.
    from django_cryptic_fields.maintenance import runner
    from django_cryptic_fields.maintenance.models import MigrationJob, MigrationLease

    return runner, MigrationJob, MigrationLease


class _RunnerContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.entry, cls.uuid_entry, cls.long_key_entry = _models()
        with connections["default"].schema_editor() as editor:
            for model in (cls.entry, cls.uuid_entry, cls.long_key_entry):
                editor.create_model(model)

    @classmethod
    def tearDownClass(cls):
        with connections["default"].schema_editor() as editor:
            for model in (cls.long_key_entry, cls.uuid_entry, cls.entry):
                editor.delete_model(model)
        super().tearDownClass()

    def setUp(self):
        _, job, lease = _types()
        lease.objects.using("default").update(
            job_id=None,
            token=None,
            expires_at=None,
            next_start_at=None,
        )
        job.objects.using("default").all().delete()
        self.entry.objects.using("default").all().delete()
        self.uuid_entry.objects.using("default").all().delete()
        self.long_key_entry.objects.using("default").all().delete()

    def _create_job(self, model=None):
        runner, _, _ = _types()
        spec = runner.make_spec(
            using="default",
            model_label=(model or self.entry)._meta.label,
            field_name="secret",
            source="aes_256_gcm:fixture:1",
            target="aes_256_gcm:fixture:2",
        )
        return runner.create_job(spec).job_id

    def _failed_run(self, job_id):
        output = StringIO()
        with self.assertRaisesRegex(CommandError, "Migration paused at its durable checkpoint"):
            call_command(
                "crypto_rewrap",
                database="default",
                job_id=str(job_id),
                stdout=output,
                **_LIMITS,
            )
        return json.loads(output.getvalue())

    def test_command_migrates_string_keys_in_batches_and_is_idempotent(self):
        _, job, _ = _types()
        first_pk = "private-fixture-a"
        _create_source(self.entry, pk=first_pk, secret="synthetic a")
        _create_source(self.entry, pk="private-fixture-b", secret="synthetic b")
        self.entry.objects.create(pk="private-fixture-c", secret=None)
        self.entry.objects.create(pk="private-fixture-d", secret="already")
        before = _raw(self.entry, first_pk)
        supplied_id = str(uuid4())
        initial, report = _command(**_spec(self.entry), job_id=supplied_id, **_LIMITS)
        self.assertEqual(initial, {"job_id": supplied_id})
        self.assertEqual(
            (report["state"], report["scanned"], report["migrated"]), ("scan_finished", 4, 2)
        )
        self.assertEqual((report["null_rows"], report["already_target"]), (1, 1))
        self.assertNotIn("private-fixture", json.dumps(report))
        self.assertNotIn("synthetic", json.dumps(report))
        self.assertEqual(job.objects.get(pk=supplied_id).cursor, "private-fixture-d")
        self.assertEqual(self.entry.objects.get(pk=first_pk).secret, "synthetic a")
        after = _raw(self.entry, first_pk)
        self.assertNotEqual(before, after)
        # Repeating the same ID/scope is idempotent and does not encrypt.
        with patch.object(
            EnvelopeBackend, "encrypt", side_effect=AssertionError("unexpected call")
        ):
            rerun = _command(**_spec(self.entry), job_id=supplied_id, **_LIMITS)[-1]
        self.assertEqual(rerun, report)
        self.assertEqual(_raw(self.entry, first_pk), after)
        self.assertEqual(_command(job_id=supplied_id, status=True), [report])

    def test_uuid_resume_after_expired_claim_keeps_checkpoint(self):
        runner, job, lease = _types()
        keys = [uuid4(), uuid4(), uuid4()]
        for pk in keys:
            _create_source(self.uuid_entry, pk=pk, secret="fixture")
        job_id = self._create_job(self.uuid_entry)
        # End a slice after one actual crypto→lock→write/checkpoint. The
        # injected stop represents the cooperative time-budget decision.
        reserve = runner._reserve
        calls = 0

        def bounded(*args):
            nonlocal calls
            calls += 1
            return reserve(*args) if calls == 1 else False

        with patch.object(runner, "_reserve", bounded):
            first = _command(job_id=job_id, **_LIMITS)[0]
        self.assertEqual((first["state"], first["scanned"]), ("ready", 1))
        checkpoint = job.objects.get(pk=job_id).cursor
        expected_pk = min(keys)
        self.assertEqual(checkpoint, str(expected_pk))
        first_ciphertext = _raw(self.uuid_entry, expected_pk)
        # Simulate the worker dying after committing a checkpoint, then
        # mark its claim expired using database time.
        job.objects.filter(pk=job_id).update(state="running")
        lease.objects.filter(pk=1).update(
            job_id=job_id,
            token=uuid4(),
            expires_at=runner._db_now("default") - timedelta(seconds=1),
        )
        final = _command(job_id=job_id, **_LIMITS)[0]
        self.assertEqual(
            (final["state"], final["scanned"], final["migrated"]), ("scan_finished", 3, 3)
        )
        self.assertEqual(_raw(self.uuid_entry, expected_pk), first_ciphertext)
        self.assertIsNone(lease.objects.get(pk=1).token)

    def test_dry_run_is_a_bounded_read_only_sample(self):
        _, job, lease = _types()
        for pk in ("fixture-a", "fixture-b", "fixture-c"):
            _create_source(self.entry, pk=pk, secret="fixture")
        original = _raw(self.entry, "fixture-a")
        statements = []

        def capture(execute, sql, params, many, context):
            statements.append(sql.upper().strip())
            return execute(sql, params, many, context)

        with (
            connections["default"].execute_wrapper(capture),
            patch.object(
                EnvelopeBackend, "encrypt", side_effect=AssertionError("unexpected encryption")
            ),
        ):
            report = _command(**_spec(self.entry), dry_run=True, **_LIMITS)[0]
        self.assertEqual((report["inspected"], report["needs_migration"]), (2, 2))
        self.assertTrue(report["sample_limited"])
        self.assertTrue(statements)
        self.assertTrue(
            all(sql.startswith("SELECT") and "FOR UPDATE" not in sql for sql in statements)
        )
        self.assertFalse(any("DCF_MAINTENANCE" in sql for sql in statements))
        self.assertFalse(job.objects.exists())
        self.assertIsNone(lease.objects.get(pk=1).next_start_at)
        self.assertEqual(_raw(self.entry, "fixture-a"), original)

    def test_foreground_conflicts_pause_without_moving_the_cursor(self):
        _, job, _ = _types()
        _create_source(self.entry, pk="fixture-a", secret="initial")
        job_id = self._create_job()
        encrypt = EnvelopeBackend.encrypt
        writes = 0

        def foreground_write(envelope, plaintext):
            nonlocal writes
            if envelope._keyring.active == _TARGET:
                writes += 1
                # A simulated old process writes the same row on an
                # independent connection while the migration uses the snapshot.
                with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=_old):
                    row = self.entry.objects.using("writer").get(pk="fixture-a")
                    row.secret = f"foreground revision {writes}"
                    row.save(using="writer", update_fields=["secret"])
            return encrypt(envelope, plaintext)

        with patch.object(EnvelopeBackend, "encrypt", foreground_write):
            report = self._failed_run(job_id)
        self.assertEqual((report["state"], report["last_error"], writes), ("paused", "conflict", 3))
        self.assertEqual(report["scanned"], 0)
        self.assertIsNone(job.objects.get(pk=job_id).cursor)
        self.assertEqual(self.entry.objects.get(pk="fixture-a").secret, "foreground revision 3")
        resumed = _command(job_id=job_id, resume=True, **_LIMITS)[0]
        self.assertEqual((resumed["state"], resumed["migrated"]), ("scan_finished", 1))
        self.assertEqual(self.entry.objects.get(pk="fixture-a").secret, "foreground revision 3")

    def _assert_control_fences_inflight_worker(self, *, cancel):
        runner, job, lease = _types()
        _create_source(self.entry, pk="fixture-a", secret="fixture")
        first_id = self._create_job()
        second_id = self._create_job()
        before = _raw(self.entry, "fixture-a")
        entered, release = threading.Event(), threading.Event()
        encrypt = EnvelopeBackend.encrypt
        calls = []

        def slow(envelope, payload):
            if envelope._keyring.active == _TARGET:
                calls.append(threading.get_ident())
                entered.set()
                if not release.wait(10):
                    raise AssertionError("fixture failed to release in-flight crypto")
            return encrypt(envelope, payload)

        def migrate(job_id):
            try:
                return runner.run_job("default", job_id)
            finally:
                connections.close_all()

        with (
            patch.object(EnvelopeBackend, "encrypt", slow),
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            future = pool.submit(migrate, first_id)
            try:
                self.assertTrue(entered.wait(5), "worker did not start crypto")
                token = lease.objects.get(pk=1).token
                self.assertIsNotNone(token)
                with self.assertRaisesRegex(runner.MigrationRunnerError, "already holds"):
                    pool.submit(migrate, second_id).result(timeout=5)
                if cancel:
                    self.assertEqual(
                        _command(job_id=first_id, cancel=True)[0]["state"], "cancelled"
                    )
                else:
                    self.assertEqual(_command(job_id=first_id, pause=True)[0]["state"], "paused")
                    # Resume may set READY, but must reject a fresh claim
                    # until the paused holder has returned from crypto.
                    with self.assertRaisesRegex(CommandError, "already holds"):
                        _command(job_id=first_id, resume=True, **_LIMITS)
                    self.assertEqual(job.objects.get(pk=first_id).state, "ready")
                    with self.assertRaisesRegex(runner.MigrationRunnerError, "already holds"):
                        pool.submit(migrate, first_id).result(timeout=5)
                # The different job must also be fenced after control, not
                # merely before pause/cancel. No second provider dispatch.
                self.assertEqual(lease.objects.get(pk=1).token, token)
                with self.assertRaisesRegex(runner.MigrationRunnerError, "already holds"):
                    pool.submit(migrate, second_id).result(timeout=5)
                self.assertEqual(len(calls), 1)
            finally:
                release.set()
            result = future.result(timeout=10)
        state = "cancelled" if cancel else "ready"
        self.assertEqual((result.state, result.scanned), (state, 0))
        self.assertEqual(_raw(self.entry, "fixture-a"), before)
        self.assertIsNone(job.objects.get(pk=first_id).cursor)
        self.assertEqual(job.objects.get(pk=second_id).state, "ready")
        self.assertIsNone(lease.objects.get(pk=1).token)
        if cancel:
            with self.assertRaisesRegex(CommandError, "terminal"):
                _command(job_id=first_id, resume=True)
            next_id = second_id
        else:
            next_id = first_id
        final = _command(job_id=next_id, **_LIMITS)[0]
        self.assertEqual((final["state"], final["migrated"]), ("scan_finished", 1))

    def test_global_lease_and_cancel_fence_inflight_worker(self):
        self._assert_control_fences_inflight_worker(cancel=True)

    def test_pause_resume_cannot_reactivate_inflight_worker(self):
        self._assert_control_fences_inflight_worker(cancel=False)

    def test_global_model_save_receivers_are_not_called_for_ledger(self):
        _, job, lease = _types()
        _create_source(self.entry, pk="fixture-a", secret="fixture")
        events = []

        def observe(sender, **_kwargs):
            if sender in (job, lease):
                events.append(sender.__name__)

        pre_save.connect(observe, weak=False)
        post_save.connect(observe, weak=False)
        try:
            job_id = self._create_job()
            self.assertEqual(_command(job_id=job_id, pause=True)[0]["state"], "paused")
            report = _command(job_id=job_id, resume=True, **_LIMITS)[0]
            self.assertEqual((report["state"], report["migrated"]), ("scan_finished", 1))
            self.assertEqual(_command(**_spec(self.entry), job_id=job_id, **_LIMITS)[-1], report)
            other_id = self._create_job()
            self.assertEqual(_command(job_id=other_id, cancel=True)[0]["state"], "cancelled")
        finally:
            pre_save.disconnect(observe)
            post_save.disconnect(observe)
        self.assertEqual(events, [])

    def test_data_and_checkpoint_rollback_together_on_real_ledger_failure(self):
        _, job, _ = _types()
        _create_source(self.entry, pk="fixture-a", secret="fixture")
        job_id = self._create_job()
        before = _raw(self.entry, "fixture-a")
        connection = connections["default"]
        table = connection.ops.quote_name(job._meta.db_table)
        with connection.cursor() as cursor:
            cursor.execute(
                f"ALTER TABLE {table} ADD CONSTRAINT dcf_test_checkpoint CHECK (scanned = 0)"
            )
        try:
            report = self._failed_run(job_id)
        finally:
            with connection.cursor() as cursor:
                cursor.execute(f"ALTER TABLE {table} DROP CONSTRAINT dcf_test_checkpoint")
        self.assertEqual((report["state"], report["last_error"]), ("paused", "storage_error"))
        self.assertEqual(_raw(self.entry, "fixture-a"), before)
        self.assertEqual((job.objects.get(pk=job_id).cursor, report["scanned"]), (None, 0))
        self.assertEqual(_command(job_id=job_id, resume=True, **_LIMITS)[0]["migrated"], 1)

    def test_rate_reservation_survives_pause_and_different_job(self):
        from time import monotonic

        runner, _, lease = _types()
        first, second = self._create_job(), self._create_job()
        claim_a, _ = runner._claim("default", first)
        assert claim_a is not None
        self.assertTrue(runner._reserve("default", claim_a, 1, monotonic() + 1))
        reservation = lease.objects.get(pk=1).next_start_at
        runner.pause("default", first)
        with self.assertRaisesRegex(runner.MigrationRunnerError, "already holds"):
            runner._claim("default", second)
        runner._finish("default", claim_a, runner.JobState.READY)
        claim_b, _ = runner._claim("default", second)
        assert claim_b is not None
        try:
            self.assertFalse(runner._reserve("default", claim_b, 100, monotonic() + 0.1))
            self.assertEqual(lease.objects.get(pk=1).next_start_at, reservation)
        finally:
            runner.cancel("default", second)
            runner._finish("default", claim_b, runner.JobState.READY)

    def test_text_primary_key_projection_refuses_truncation_before_crypto(self):
        runner, job, _ = _types()
        short_key = "private-fixture-a"
        long_key = "z" * 2048
        _create_source(self.long_key_entry, id=short_key, secret="first-fixture")
        _create_source(self.long_key_entry, id=long_key, secret="oversized-fixture")
        before = _raw(self.long_key_entry, long_key)
        job_id = self._create_job(model=self.long_key_entry)
        with patch.object(runner, "_migrate_row", wraps=runner._migrate_row) as migrate:
            report = self._failed_run(job_id)
        self.assertEqual((report["state"], report["last_error"]), ("paused", "invalid_cursor"))
        self.assertEqual((job.objects.get(pk=job_id).cursor, report["scanned"]), (short_key, 1))
        self.assertEqual(_raw(self.long_key_entry, long_key), before)
        self.assertEqual([call.args[1] for call in migrate.call_args_list], [short_key])
        self.assertNotIn(short_key, repr(report))
        self.assertNotIn(long_key, repr(report))

    def test_empty_table_still_validates_configured_writer(self):
        _, job, _ = _types()
        job_id = self._create_job()
        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=_old):
            report = self._failed_run(job_id)
            with self.assertRaisesRegex(CommandError, "Migration configuration is invalid"):
                _command(**_spec(self.entry), dry_run=True, **_LIMITS)
        self.assertEqual((report["state"], report["last_error"]), ("paused", "configuration"))
        self.assertEqual((job.objects.get(pk=job_id).cursor, report["scanned"]), (None, 0))

    def test_naive_timezone_refused_before_state_write(self):
        _, job, lease = _types()
        with override_settings(USE_TZ=False), self.assertRaisesRegex(CommandError, "USE_TZ=True"):
            _command(**_spec(self.entry), **_LIMITS)
        self.assertFalse(job.objects.exists())
        self.assertIsNone(lease.objects.get(pk=1).token)

    def test_raw_sql_begin_refused_before_any_ledger_statement(self):
        runner, job, lease = _types()
        job_id = self._create_job()
        _create_source(self.entry, pk="fixture-a", secret="fixture")
        before = _raw(self.entry, "fixture-a")
        connection = connections["default"]
        statements = []

        def capture(execute, sql, params, many, context):
            statements.append(sql.upper().strip())
            return execute(sql, params, many, context)

        with connection.cursor() as cursor:
            cursor.execute("BEGIN")
            try:
                self.assertTrue(connection.get_autocommit())
                self.assertFalse(connection.in_atomic_block)
                commands = (
                    {"job_id": job_id},
                    {"job_id": job_id, "status": True},
                    {"job_id": job_id, "pause": True},
                    {"job_id": job_id, "cancel": True},
                    {"job_id": job_id, "resume": True},
                    {**_spec(self.entry), "dry_run": True},
                    _spec(self.entry),
                )
                with (
                    connection.execute_wrapper(capture),
                    patch.object(runner, "_validate_spec", side_effect=AssertionError("provider")),
                ):
                    for options in commands:
                        with (
                            self.subTest(options=options),
                            self.assertRaisesRegex(CommandError, "autocommit"),
                        ):
                            _command(**options, **_LIMITS)
                self.assertEqual(statements, [])
            finally:
                cursor.execute("ROLLBACK")
        self.assertEqual(job.objects.count(), 1)
        self.assertEqual(job.objects.get(pk=job_id).state, "ready")
        self.assertIsNone(job.objects.get(pk=job_id).cursor)
        self.assertIsNone(lease.objects.get(pk=1).token)
        self.assertEqual(_raw(self.entry, "fixture-a"), before)

    def _assert_dirty_job_refused(self, *, raw_begin, failing_provider=False):
        runner, job, lease = _types()
        job_id = self._create_job()
        _create_source(self.entry, pk="fixture-a", secret="fixture")
        before = _raw(self.entry, "fixture-a")
        connection = connections["default"]
        dirty = False
        dispatches = 0
        statements = []

        def capture(execute, sql, params, many, context):
            if dirty:
                statements.append(sql.upper().strip())
            return execute(sql, params, many, context)

        def enter_transaction():
            nonlocal dirty, dispatches
            dispatches += 1
            if not raw_begin:
                connection.set_autocommit(False)
            with connection.cursor() as cursor:
                if raw_begin:
                    cursor.execute("BEGIN")
                # A transaction-local setting also detects unintended rollback
                # or commit followed by a fresh native transaction.
                cursor.execute("SET LOCAL application_name = 'dcf-dirty-job-fixture'")
            dirty = True

        def dirty_resolver(policy, purpose):
            enter_transaction()
            return _new(policy, purpose)

        def dirty_encrypt(_envelope, _payload):
            enter_transaction()
            raise RetryableTransportError("synthetic transport failure")

        try:
            with ExitStack() as stack:
                stack.enter_context(connection.execute_wrapper(capture))
                if failing_provider:
                    stack.enter_context(patch.object(EnvelopeBackend, "encrypt", dirty_encrypt))
                else:
                    stack.enter_context(
                        override_settings(DCF_FIELD_ENVELOPE_RESOLVER=dirty_resolver)
                    )
                with self.assertRaisesRegex(runner.MigrationRunnerError, "autocommit"):
                    runner.run_job("default", job_id)
            self.assertTrue(dirty)
            self.assertEqual(dispatches, 1)
            # Guarding finalization must not issue even one more SQL statement
            # on the modified connection, let alone touch the durable ledger.
            self.assertEqual(statements, [])
            self.assertEqual(connection.get_autocommit(), raw_begin)
            self.assertFalse(connection.in_atomic_block)
            with connection.cursor() as cursor:
                cursor.execute("SHOW application_name")
                self.assertEqual(cursor.fetchone()[0], "dcf-dirty-job-fixture")
            durable = job.objects.using("writer").get(pk=job_id)
            self.assertEqual((durable.state, durable.scanned, durable.cursor), ("running", 0, None))
            retained = lease.objects.using("writer").get(pk=1)
            self.assertEqual(retained.job_id, job_id)
            self.assertIsNotNone(retained.token)
        finally:
            # The caller, not the failed runner, restores its connection.
            if raw_begin:
                with connection.cursor() as cursor:
                    cursor.execute("ROLLBACK")
            else:
                connection.rollback()
                connection.set_autocommit(True)
        self.assertEqual(job.objects.get(pk=job_id).state, "running")
        self.assertEqual(_raw(self.entry, "fixture-a"), before)
        self.assertEqual(lease.objects.get(pk=1).token, retained.token)
        # Simulate the documented recovery window, without sleeping or
        # discarding the lease/token while the previous transaction is dirty.
        lease.objects.filter(pk=1).update(
            expires_at=runner._db_now("default") - timedelta(seconds=1)
        )
        result = _command(job_id=job_id, **_LIMITS)[0]
        self.assertEqual((result["state"], result["migrated"]), ("scan_finished", 1))
        self.assertNotEqual(_raw(self.entry, "fixture-a"), before)
        self.assertIsNone(lease.objects.get(pk=1).token)

    def test_resolver_manual_autocommit_false_refuses_false_finish(self):
        self._assert_dirty_job_refused(raw_begin=False)

    def test_resolver_raw_begin_refuses_false_finish(self):
        self._assert_dirty_job_refused(raw_begin=True)

    def test_retryable_provider_leaving_raw_transaction_never_retries(self):
        self._assert_dirty_job_refused(raw_begin=True, failing_provider=True)

    def test_reject_outer_transaction_and_scope_reuse_before_crypto(self):
        _, job, _ = _types()
        job_id = self._create_job()
        with (
            transaction.atomic(using="default"),
            self.assertRaisesRegex(CommandError, "autocommit"),
        ):
            _command(job_id=job_id, **_LIMITS)
        self.assertEqual(job.objects.get(pk=job_id).state, "ready")
        with self.assertRaisesRegex(CommandError, "bound to another scope or route"):
            _command(**_spec(self.uuid_entry), job_id=job_id, **_LIMITS)
        self.assertEqual(job.objects.count(), 1)


def _run(mode: str) -> int:
    from django.conf import settings

    if "django_cryptic_fields.maintenance" in sys.modules:
        raise AssertionError("Base package import activated optional maintenance")
    with tempfile.TemporaryDirectory(prefix="dcf-migration-runner-") as directory:
        if mode == "postgresql":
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
        elif mode == "sqlite":
            config = {
                "ENGINE": "django.db.backends.sqlite3",
                "NAME": str(Path(directory) / "refusal.sqlite3"),
            }
        else:
            raise ValueError("Expected sqlite or postgresql.")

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
        if mode == "sqlite":
            try:
                call_command("crypto_rewrap", database="default", job_id=str(uuid4()), status=True)
            except CommandError as exc:
                assert "requires PostgreSQL" in str(exc)
                assert connections["default"].introspection.table_names() == []
                return 0
            return 1
        connection = connections["default"]
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_database(), current_user, inet_server_port()")
                if cursor.fetchone() != (_PG_DB, _PG_DB, 5432):
                    raise RuntimeError("Not the disposable PostgreSQL fixture.")
            # Use Django's public command to apply the optional component's
            # actual packaged migration, not schema-only substitutes.
            with redirect_stdout(StringIO()):
                call_command("migrate", _LEDGER, database="default", verbosity=0, interactive=False)
            try:
                suite = unittest.defaultTestLoader.loadTestsFromTestCase(_RunnerContract)
                result = unittest.TextTestRunner(verbosity=2).run(suite)
                return int(
                    not result.testsRun or not result.wasSuccessful() or bool(result.skipped)
                )
            finally:
                MigrationExecutor(connection).migrate([(_LEDGER, None)])
        finally:
            connections.close_all()


class OptionalMaintenanceTests(unittest.TestCase):
    def test_base_import_and_sqlite_refusal(self):
        result = subprocess.run(
            [sys.executable, "-I", str(Path(__file__).resolve()), "sqlite"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


def load_tests(loader, _suite, _pattern):
    return loader.loadTestsFromTestCase(OptionalMaintenanceTests)


if __name__ == "__main__":
    raise SystemExit(_run(sys.argv[1]))
