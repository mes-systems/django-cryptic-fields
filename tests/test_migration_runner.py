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
from contextlib import ExitStack, contextmanager, redirect_stdout
from datetime import timedelta
from io import StringIO
from itertools import pairwise
from pathlib import Path
from time import monotonic
from unittest.mock import patch
from uuid import uuid4

import django
from django.apps import AppConfig
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import DatabaseError, connections, models, transaction
from django.db.migrations.executor import MigrationExecutor
from django.db.models.signals import post_save, pre_save
from django.test import override_settings

from django_cryptic_fields import (
    AESGCMBackend,
    BatchFailureReason,
    BatchOperationError,
    EncryptedTextField,
    EnvelopeBackend,
    EnvelopeLimits,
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


def _envelope(active, policy, purpose, *, limits=None):
    return EnvelopeBackend(
        policy_id=policy,
        purpose=purpose,
        keyring=KeyringSnapshot(active=active, routes={_SOURCE: "old", _TARGET: "new"}),
        backends={"old": AESGCMBackend(bytes(range(32))), "new": AESGCMBackend(b"x" * 32)},
        limits=EnvelopeLimits() if limits is None else limits,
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


@contextmanager
def _native_pair(*, decrypt=None, encrypt=None):
    # Test the normal envelope admission/runner with real AES operations.
    # No production AES capability is changed.
    def local_decrypt(backend, values):
        return [backend.decrypt(value) for value in values]

    def local_encrypt(backend, values):
        return [backend.encrypt(value) for value in values]

    with (
        patch.object(AESGCMBackend, "decrypt_many", decrypt or local_decrypt, create=True),
        patch.object(AESGCMBackend, "encrypt_many", encrypt or local_encrypt, create=True),
    ):
        yield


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

    def _dispatch_gate(self):
        runner, _, _ = _types()
        job_id = self._create_job()
        claim, _ = runner._claim("default", job_id)
        self.assertIsNotNone(claim)
        spec = runner.make_spec(
            using="default",
            model_label=self.entry._meta.label,
            field_name="secret",
            source="aes_256_gcm:fixture:1",
            target="aes_256_gcm:fixture:2",
        )

        def gate():
            # Scope includes a connection object; bind it on the calling
            # thread rather than carrying a different thread's connection.
            scope = runner._BoundScope.read(spec)
            envelope = runner._validate_spec(spec, scope=scope)
            return runner._gate_dispatch(
                scope, claim, None, monotonic() + 15, envelope, resolve=True
            )

        return job_id, gate

    def test_dispatch_gate_two_statements_and_checkpoint_validation(self):
        runner, jobs, _ = _types()
        job_id, gate = self._dispatch_gate()
        statements = []

        def observe(execute, sql, params, many, context):
            statements.append(sql)
            return execute(sql, params, many, context)

        with connections["default"].execute_wrapper(observe):
            self.assertTrue(gate())
        self.assertEqual(len(statements), 2)
        jobs.objects.filter(pk=job_id).update(cursor="different checkpoint")
        with self.assertRaisesRegex(runner.MigrationRunnerError, "scope or checkpoint changed"):
            gate()
        jobs.objects.filter(pk=job_id).update(cursor=None, target_route="aes_256_gcm:fixture:3")
        with self.assertRaisesRegex(runner.MigrationRunnerError, "scope or checkpoint changed"):
            gate()

    def test_dispatch_gate_distinguishes_missing_job_and_lease(self):
        runner, jobs, leases = _types()
        job_id, gate = self._dispatch_gate()
        jobs.objects.filter(pk=job_id).update(database_alias="writer")
        with self.assertRaisesRegex(runner.MigrationRunnerError, "job not found"):
            gate()
        jobs.objects.filter(pk=job_id).delete()
        with self.assertRaisesRegex(runner.MigrationRunnerError, "job not found"):
            gate()
        leases.objects.filter(pk=1).delete()
        try:
            with self.assertRaisesRegex(runner.MigrationRunnerError, "Initialize"):
                gate()
        finally:
            leases.objects.create(pk=1)

    def _dispatch_gate_while_blocked(self, gate, locked_row, on_wait):
        # Wait for the real server's lock graph, not an assumed sleep or a
        # mock of either clock. The worker uses its own database connection.
        connected = threading.Event()
        worker_pid = []

        def worker():
            try:
                with connections["default"].cursor() as cur:
                    cur.execute("SELECT pg_backend_pid()")
                    worker_pid.append(cur.fetchone()[0])
                connected.set()
                return gate()
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=1) as pool:
            with transaction.atomic(using="default"):
                locked_row.select_for_update().get()
                future = pool.submit(worker)
                self.assertTrue(connected.wait(5))
                with connections["default"].cursor() as cur:
                    cur.execute("SELECT pg_backend_pid()")
                    owner_pid = cur.fetchone()[0]
                    polling_deadline = monotonic() + 3
                    while True:
                        cur.execute("SELECT pg_blocking_pids(%s)", worker_pid)
                        if owner_pid in cur.fetchone()[0]:
                            break
                        if future.done():
                            self.fail(
                                f"gate completed before waiting: {type(future.exception()).__name__}"
                            )
                        self.assertLess(monotonic(), polling_deadline, "gate never waited")
                        threading.Event().wait(0.01)
                on_wait()
            return future.result(timeout=8)

    def _assert_dispatch_gate_expiry_after_lock_wait(self, *, lock_lease):
        runner, jobs, leases = _types()
        job_id, gate = self._dispatch_gate()
        # Real lease expiry occurs while the other transaction holds a
        # target lock. The old timestamp must never admit dispatch.
        expires = runner._db_now("default") + timedelta(seconds=2)
        leases.objects.filter(pk=1).update(expires_at=expires)
        held = leases.objects.filter(pk=1) if lock_lease else jobs.objects.filter(pk=job_id)

        def on_wait():
            self.assertLess(runner._db_now("default"), expires)
            if lock_lease:
                # The waiting gate cannot lock the job before the lease.
                with transaction.atomic(using="writer"):
                    jobs.objects.using("writer").select_for_update(nowait=True).get(pk=job_id)
            else:
                # A gate blocked on the job must already hold the lease.
                with (
                    self.assertRaises(DatabaseError),
                    transaction.atomic(using="writer"),
                ):
                    leases.objects.using("writer").select_for_update(nowait=True).get(pk=1)
            wait_deadline = monotonic() + 3
            while runner._db_now("default") <= expires:
                self.assertLess(monotonic(), wait_deadline)
                threading.Event().wait(0.01)

        with self.assertRaises(runner._LeaseLost):
            self._dispatch_gate_while_blocked(gate, held, on_wait)

    def test_dispatch_gate_clock_after_lease_lock_wait(self):
        self._assert_dispatch_gate_expiry_after_lock_wait(lock_lease=True)

    def test_dispatch_gate_clock_after_job_lock_wait(self):
        self._assert_dispatch_gate_expiry_after_lock_wait(lock_lease=False)

    def _assert_dispatch_gate_fresh_job_after_lock_wait(self, lock_lease, error, **changes):
        _, jobs, leases = _types()
        job_id, gate = self._dispatch_gate()
        held = leases.objects.filter(pk=1) if lock_lease else jobs.objects.filter(pk=job_id)

        def change_job():
            # The operator locks the job after the held lease (or already
            # holds the job). The gate's statement snapshot predates this
            # committed update; locking must see the current row.
            jobs.objects.select_for_update().get(pk=job_id)
            jobs.objects.filter(pk=job_id).update(**changes)

        with self.assertRaises(error):
            self._dispatch_gate_while_blocked(gate, held, change_job)

    def test_dispatch_gate_sees_job_pause_committed_while_waiting_for_lease(self):
        runner, _, _ = _types()
        self._assert_dispatch_gate_fresh_job_after_lock_wait(
            True, runner._LeaseLost, state="paused"
        )

    def test_dispatch_gate_sees_job_checkpoint_committed_while_waiting_for_lease(self):
        runner, _, _ = _types()
        self._assert_dispatch_gate_fresh_job_after_lock_wait(
            True, runner.MigrationRunnerError, cursor="new checkpoint"
        )

    def test_dispatch_gate_sees_job_scope_committed_while_waiting_for_job(self):
        runner, _, _ = _types()
        self._assert_dispatch_gate_fresh_job_after_lock_wait(
            False, runner.MigrationRunnerError, target_route="aes_256_gcm:fixture:3"
        )

    def test_dispatch_gate_preserves_stricter_lock_timeout_and_releases_fence(self):
        _, jobs, _ = _types()
        job_id, gate = self._dispatch_gate()

        def worker():
            connection = connections["default"]
            try:
                with connection.cursor() as cur:
                    cur.execute("SET lock_timeout = '200ms'")
                with self.assertRaises(DatabaseError) as error:
                    gate()
                cause = error.exception.__cause__
                self.assertEqual(
                    getattr(cause, "sqlstate", getattr(cause, "pgcode", None)), "55P03"
                )
                with connection.cursor() as cur:
                    cur.execute("SHOW lock_timeout")
                    self.assertEqual(cur.fetchone()[0], "200ms")
            finally:
                connections.close_all()

        with ThreadPoolExecutor(max_workers=1) as pool, transaction.atomic(using="default"):
            jobs.objects.select_for_update().get(pk=job_id)
            # Must fail while the lock is held, not after we release it.
            pool.submit(worker).result(timeout=3)
        # A failed job-lock attempt must release the gate's earlier lease lock.
        self.assertTrue(gate())

    def test_bound_lock_timeout_exact_cap_and_session_restore(self):
        from django_cryptic_fields.maintenance.row import _bound_lock_wait

        connection = connections["default"]

        def setting(name):
            with connection.cursor() as cur:
                cur.execute("SELECT pg_catalog.current_setting(%s)", [name])
                return cur.fetchone()[0]

        def set_session(name, value):
            with connection.cursor() as cur:
                cur.execute("SELECT pg_catalog.set_config(%s, %s, false)", [name, value])

        original_style, original_timeout = setting("intervalstyle"), setting("lock_timeout")
        try:
            for style in ("postgres", "postgres_verbose", "sql_standard", "iso_8601"):
                set_session("intervalstyle", style)
                for ms in (0, 1, 200, 4999, 5000, 5001, 60000, 3600000, 2147483647):
                    with self.subTest(style=style, timeout=ms):
                        set_session("lock_timeout", str(ms))
                        before = setting("lock_timeout")
                        for rollback in (False, True):
                            with transaction.atomic(using="default"):
                                _bound_lock_wait(connection)
                                with connection.cursor() as cur:
                                    cur.execute(
                                        "SELECT setting::integer FROM pg_catalog.pg_settings "
                                        "WHERE name = 'lock_timeout'"
                                    )
                                    self.assertEqual(
                                        cur.fetchone()[0], min(ms, 5000) if ms else 5000
                                    )
                                if rollback:
                                    transaction.set_rollback(True, using="default")
                            self.assertEqual(setting("lock_timeout"), before)
        finally:
            set_session("lock_timeout", original_timeout)
            set_session("intervalstyle", original_style)

    def test_scalar_command_sets_timeout_once_before_ordered_commit_locks(self):
        _create_source(self.entry, pk="fixture-a", secret="synthetic")
        job_id = self._create_job()
        encrypt = AESGCMBackend.encrypt
        tracking = False
        locks = []

        def observe(execute, sql, params, many, context):
            nonlocal tracking
            if tracking:
                if "set_config('lock_timeout'" in sql:
                    locks.append("timeout")
                if "FOR UPDATE" in sql:
                    if "migrationlease" in sql:
                        locks.append("lease")
                    elif "migrationjob" in sql:
                        locks.append("job")
                    elif self.entry._meta.db_table in sql:
                        locks.append("row")
                        tracking = False
            return execute(sql, params, many, context)

        def encrypted(backend, value):
            nonlocal tracking
            ciphertext = encrypt(backend, value)
            tracking = True
            return ciphertext

        with (
            patch.object(AESGCMBackend, "encrypt", encrypted),
            connections["default"].execute_wrapper(observe),
        ):
            report = _command(job_id=job_id, **_LIMITS)[0]
        self.assertEqual((report["state"], report["migrated"]), ("scan_finished", 1))
        self.assertEqual(locks, ["timeout", "lease", "job", "row"])

    def test_scalar_command_pause_between_phases_requires_fresh_gate(self):
        runner, jobs, _ = _types()
        _create_source(self.entry, pk="fixture-a", secret="synthetic")
        original = _raw(self.entry, "fixture-a")
        job_id = self._create_job()
        decrypt = AESGCMBackend.decrypt
        reads = []

        def decode(backend, value):
            payload = decrypt(backend, value)
            reads.append(1)
            self.assertEqual(runner.pause("default", job_id).state, "paused")
            return payload

        def no_encrypt(*args):
            self.fail("Encryption started after a committed pause.")

        with (
            patch.object(AESGCMBackend, "decrypt", decode),
            patch.object(AESGCMBackend, "encrypt", no_encrypt),
        ):
            report = _command(job_id=job_id, **_LIMITS)[0]
        self.assertEqual(reads, [1])
        self.assertEqual((report["state"], report["scanned"]), ("paused", 0))
        self.assertIsNone(jobs.objects.get(pk=job_id).cursor)
        self.assertEqual(_raw(self.entry, "fixture-a"), original)
        resumed = _command(job_id=job_id, resume=True, **_LIMITS)[0]
        self.assertEqual((resumed["state"], resumed["migrated"]), ("scan_finished", 1))
        self.assertEqual(self.entry.objects.get(pk="fixture-a").secret, "synthetic")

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

    @contextmanager
    def _sibling_table(self, keys):
        model = self.entry
        original = model._meta.db_table
        sibling = original + "_scope_shadow"
        for pk in keys:
            _create_source(model, pk=pk, secret="source fixture")
        original_raw = [_raw(model, pk) for pk in keys]
        model._meta.db_table = sibling
        try:
            with connections["default"].schema_editor() as editor:
                editor.create_model(model)
            for pk in keys:
                _create_source(model, pk=pk, secret="sibling fixture")
            sibling_raw = [_raw(model, pk) for pk in keys]
        finally:
            model._meta.db_table = original
        try:
            yield original, sibling, original_raw, sibling_raw
        finally:
            model._meta.db_table = sibling
            try:
                with connections["default"].schema_editor() as editor:
                    editor.delete_model(model)
            finally:
                model._meta.db_table = original
                model.objects.all().delete()

    def test_native_window_scope_is_pinned_before_first_resolver_and_page(self):
        runner, jobs, _ = _types()
        keys = ("fixture-a", "fixture-b")

        def check(drift_call):
            with self.subTest(drift_call=drift_call), self._sibling_table(keys) as fixture:
                original, sibling, original_raw, sibling_raw = fixture
                job_id = self._create_job()
                calls = 0
                statements = []

                def resolver(policy, purpose):
                    nonlocal calls
                    calls += 1
                    if calls == drift_call:
                        self.entry._meta.db_table = sibling
                    return _new(policy, purpose)

                def measure(execute, sql, params, many, context):
                    statements.append(sql)
                    return execute(sql, params, many, context)

                with (
                    _native_pair(),
                    override_settings(DCF_FIELD_ENVELOPE_RESOLVER=resolver),
                    patch.object(AESGCMBackend, "decrypt") as decrypt,
                    patch.object(AESGCMBackend, "encrypt") as encrypt,
                    connections["default"].execute_wrapper(measure),
                ):
                    report = runner.run_job("default", job_id, limits=runner.RunLimits(2, 100, 15))
                self.entry._meta.db_table = original
                self.assertEqual([_raw(self.entry, pk) for pk in keys], original_raw)
                self.entry._meta.db_table = sibling
                self.assertEqual([_raw(self.entry, pk) for pk in keys], sibling_raw)
                self.entry._meta.db_table = original
                self.assertEqual(
                    (report.state, report.last_error, report.scanned, calls),
                    ("paused", "policy_changed", 0, drift_call),
                )
                decrypt.assert_not_called()
                encrypt.assert_not_called()
                self.assertIsNone(jobs.objects.get(pk=job_id).cursor)
                self.assertFalse(any(f'"{sibling}"' in sql for sql in statements))
                self.assertFalse(
                    any(sql.lstrip().startswith(f'UPDATE "{original}"') for sql in statements)
                )

        for drift_call in (1, 2):
            check(drift_call)

    def test_native_window_scope_drift_after_committed_prefix_fences_scalar_tail_and_conflict(self):
        runner, jobs, _ = _types()
        keys = ("fixture-a", "fixture-b", "fixture-c")
        original_apply = runner._apply_row

        def check(conflict):
            with self.subTest(conflict=conflict), self._sibling_table(keys) as fixture:
                original, sibling, original_raw, sibling_raw = fixture
                job_id = self._create_job()
                drift = False
                reads, writes = [], []
                target = keys[1] if conflict else keys[2]

                def observe(spec, claim, pk, cursor, *args, **kwargs):
                    nonlocal drift
                    prepared = kwargs.get("prepared")
                    if pk == target:
                        if conflict and prepared is not None:
                            self.entry.objects.using("writer").filter(pk=pk).update(secret=None)
                        elif prepared is None:
                            drift = True
                    return original_apply(spec, claim, pk, cursor, *args, **kwargs)

                def resolver(policy, purpose):
                    if drift:
                        self.entry._meta.db_table = sibling
                    return _new(policy, purpose)

                def decrypt(backend, values):
                    reads.append(len(values))
                    return [backend.decrypt(value) for value in values]

                def encrypt(backend, values):
                    writes.append(len(values))
                    return [backend.encrypt(value) for value in values]

                with (
                    _native_pair(decrypt=decrypt, encrypt=encrypt),
                    override_settings(DCF_FIELD_ENVELOPE_RESOLVER=resolver),
                    patch.object(runner, "_apply_row", observe),
                ):
                    report = runner.run_job(
                        "default", job_id, limits=runner.RunLimits(3 if conflict else 2, 100, 15)
                    )
                self.entry._meta.db_table = original
                self.assertEqual(
                    (report.state, report.last_error, report.scanned),
                    ("paused", "policy_changed", 1 if conflict else 2),
                )
                self.assertEqual(
                    jobs.objects.get(pk=job_id).cursor, keys[0] if conflict else keys[1]
                )
                self.assertEqual(_raw(self.entry, keys[2]), original_raw[2])
                if conflict:
                    self.assertIsNone(self.entry.objects.get(pk=keys[1]).secret)
                self.entry._meta.db_table = sibling
                self.assertEqual([_raw(self.entry, pk) for pk in keys], sibling_raw)
                self.entry._meta.db_table = original
                self.assertEqual((reads, writes), ([3], [3]) if conflict else ([2], [2]))

        for conflict in (False, True):
            check(conflict)

    def test_native_window_policy_drift_during_resolver_or_claim_fence_stops_next_phase(self):
        from django.conf import settings

        runner, jobs, _ = _types()
        keys = ("fixture-a", "fixture-b")

        def check(during):
            with self.subTest(during=during):
                for pk in keys:
                    _create_source(self.entry, pk=pk, secret="synthetic")
                before = [_raw(self.entry, pk) for pk in keys]
                job_id = self._create_job()
                reads, writes = [], []
                changed = False

                def denied(*args):
                    return None

                def resolver(policy, purpose):
                    nonlocal changed
                    if reads and during in ("resolver", "pqc") and not changed:
                        changed = True
                        if during == "resolver":
                            settings.DCF_FIELD_ENVELOPE_RESOLVER = denied
                        else:
                            settings.DCF_FORCE_NIST_PQC_GUIDANCE = True
                    return _new(policy, purpose)

                def measure(execute, sql, params, many, context):
                    nonlocal changed
                    result = execute(sql, params, many, context)
                    if reads and during == "claim" and "clock_timestamp" in sql and not changed:
                        changed = True
                        settings.DCF_FIELD_ENVELOPE_RESOLVER = denied
                    return result

                def decrypt(backend, values):
                    reads.append(len(values))
                    return [backend.decrypt(value) for value in values]

                def encrypt(backend, values):
                    writes.append(len(values))
                    return [backend.encrypt(value) for value in values]

                with (
                    _native_pair(decrypt=decrypt, encrypt=encrypt),
                    override_settings(
                        DCF_FIELD_ENVELOPE_RESOLVER=resolver, DCF_FORCE_NIST_PQC_GUIDANCE=False
                    ),
                    connections["default"].execute_wrapper(measure),
                ):
                    report = runner.run_job("default", job_id, limits=runner.RunLimits(2, 100, 15))
                self.assertTrue(changed)
                self.assertEqual(
                    (report.state, report.last_error, report.scanned),
                    ("paused", "policy_changed", 0),
                )
                self.assertEqual((reads, writes), ([2], []))
                self.assertIsNone(jobs.objects.get(pk=job_id).cursor)
                self.assertEqual([_raw(self.entry, pk) for pk in keys], before)
                self.entry.objects.all().delete()

        for during in ("resolver", "pqc", "claim"):
            check(during)

    def test_native_window_low_rate_scalar_fallback_retries_transient_failure(self):
        runner, _, lease = _types()
        for pk in ("fixture-a", "fixture-b"):
            _create_source(self.entry, pk=pk, secret="synthetic")
        job_id = self._create_job()
        epoch = runner._db_now("default")
        elapsed = 0.0
        calls = []
        encrypt = AESGCMBackend.encrypt

        def sleep(seconds):
            nonlocal elapsed
            elapsed += seconds

        def transient(backend, value):
            calls.append(lease.objects.get(pk=1).next_start_at)
            if len(calls) == 1:
                raise RetryableTransportError("synthetic")
            return encrypt(backend, value)

        def forbidden(*args):
            self.fail("At this rate no multi-item operation can be admitted.")

        with (
            _native_pair(decrypt=forbidden, encrypt=forbidden),
            patch.object(AESGCMBackend, "encrypt", transient),
            patch.object(runner, "_db_now", lambda _: epoch + timedelta(seconds=elapsed)),
            patch.object(runner, "monotonic", lambda: elapsed),
            patch.object(runner, "sleep", sleep),
        ):
            report = runner.run_job("default", job_id, limits=runner.RunLimits(2, 1, 10))
        self.assertEqual((report.state, report.scanned, report.migrated), ("scan_finished", 2, 2))
        self.assertEqual(calls, [epoch + timedelta(seconds=i) for i in (1, 2, 3)])

    def test_native_window_short_slice_and_completed_crypto_preserve_progress(self):
        runner, jobs, _ = _types()
        keys = ("fixture-a", "fixture-b", "fixture-c")

        def check(budget, latency, expected):
            with self.subTest(budget=budget):
                for pk in keys:
                    _create_source(self.entry, pk=pk, secret="synthetic")
                job_id = self._create_job()
                elapsed = 0.0
                epoch = runner._db_now("default")
                encrypt, decrypt = AESGCMBackend.encrypt, AESGCMBackend.decrypt
                calls = []

                def sleep(seconds):
                    nonlocal elapsed
                    elapsed += seconds

                def scalar(fn, name):
                    def run(backend, value):
                        self.assertLess(elapsed, budget)
                        calls.append((name, 1))
                        sleep(latency)
                        return fn(backend, value)

                    return run

                def batch(fn, name):
                    def run(backend, values):
                        self.assertLess(elapsed, budget)
                        calls.append((name, len(values)))
                        sleep(latency)
                        return [fn(backend, value) for value in values]

                    return run

                # 100/s admits all three before the first slow native phase.
                # Its final result arrives after the cooperative deadline;
                # already-prepared rows can finish CAS, no new phase begins.
                with (
                    _native_pair(
                        decrypt=batch(decrypt, "batch decrypt"),
                        encrypt=batch(encrypt, "batch encrypt"),
                    ),
                    patch.object(AESGCMBackend, "decrypt", scalar(decrypt, "scalar decrypt")),
                    patch.object(AESGCMBackend, "encrypt", scalar(encrypt, "scalar encrypt")),
                    patch.object(runner, "_db_now", lambda _: epoch + timedelta(seconds=elapsed)),
                    patch.object(runner, "monotonic", lambda: elapsed),
                    patch.object(runner, "sleep", sleep),
                ):
                    report = runner.run_job(
                        "default",
                        job_id,
                        limits=runner.RunLimits(3, 4 if budget == 1 else 100, budget),
                    )
                self.assertEqual((report.scanned, report.migrated), (expected, expected))
                self.assertEqual(jobs.objects.get(pk=job_id).cursor, keys[expected - 1])
                if budget == 1:
                    self.assertEqual(calls[:2], [("scalar decrypt", 1), ("scalar encrypt", 1)])
                    self.assertFalse(any(name.startswith("batch") for name, _ in calls))
                else:
                    self.assertEqual(calls, [("batch decrypt", 3), ("batch encrypt", 3)])
                self.entry.objects.all().delete()

        for args in ((1, 0.39, 1), (3, 1.6, 3)):
            check(*args)

    def test_native_deadline_fallback_survives_fresh_sync_claim_and_operator_control(self):
        runner, jobs, _ = _types()
        keys = ("fixture-a", "fixture-b", "fixture-c")
        for pk in keys:
            _create_source(self.entry, pk=pk, secret="synthetic")
        job_id = self._create_job()
        before = [_raw(self.entry, pk) for pk in keys]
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

        limits = runner.RunLimits(3, 4, 3)
        with (
            _native_pair(
                decrypt=batch(decrypt, "batch decrypt", 2.9),
                encrypt=batch(encrypt, "batch encrypt", 0.39),
            ),
            patch.object(AESGCMBackend, "decrypt", scalar(decrypt, "scalar decrypt")),
            patch.object(AESGCMBackend, "encrypt", scalar(encrypt, "scalar encrypt")),
            patch.object(runner, "_db_now", lambda _: epoch + timedelta(seconds=elapsed)),
            patch.object(runner, "monotonic", lambda: elapsed),
            patch.object(runner, "sleep", sleep),
        ):
            first = runner.run_job("default", job_id, limits=limits)
            self.assertEqual(
                (first.state, first.last_error, first.scanned), ("ready", "window_deadline", 0)
            )
            self.assertEqual(calls, [("batch decrypt", 2)])
            self.assertEqual([_raw(self.entry, pk) for pk in keys], before)
            self.assertIsNone(jobs.objects.get(pk=job_id).cursor)
            # No process-local memo is needed; the next claim observes the
            # persisted reason and does not repeat the refused native window.
            calls.clear()
            second = runner.run_job("default", job_id, limits=limits)
            self.assertEqual(
                (second.state, second.last_error, second.scanned), ("scan_finished", None, 3)
            )
            self.assertEqual(calls, [("scalar decrypt", 1), ("scalar encrypt", 1)] * 3)

        # Explicit pause/resume can re-enable native selection after the
        # operator increases the time budget or fixes provider performance.
        new_job = self._create_job()
        jobs.objects.filter(pk=new_job).update(last_error="window_deadline")
        self.assertEqual(runner.pause("default", new_job).last_error, "window_deadline")
        self.assertIsNone(runner.resume("default", new_job).last_error)

    def test_mixed_route_window_has_no_later_provider_dispatch_after_pause(self):
        runner, jobs, _ = _types()

        def check(source_rows):
            keys = tuple(f"fixture-{i}" for i in range(source_rows + 1))
            for pk in keys[:-1]:
                _create_source(self.entry, pk=pk, secret="old")
            self.entry.objects.create(pk=keys[-1], secret="target")
            originals = [_raw(self.entry, pk) for pk in keys]
            job_id = self._create_job()
            decrypt = AESGCMBackend.decrypt
            calls = []

            def pause():
                try:
                    return runner.pause("default", job_id)
                finally:
                    connections.close_all()

            def observed(backend, values):
                calls.append((len(values), runner.status("default", job_id).state))
                if len(calls) == 1:
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        self.assertEqual(pool.submit(pause).result(timeout=5).state, "paused")
                return [decrypt(backend, value) for value in values]

            def scalar(backend, value):
                return observed(backend, [value])[0]

            def forbidden(*args):
                self.fail("No encryption is permitted after the first provider dispatch pauses.")

            with (
                _native_pair(decrypt=observed, encrypt=forbidden),
                patch.object(AESGCMBackend, "decrypt", scalar),
                patch.object(AESGCMBackend, "encrypt", forbidden),
            ):
                report = runner.run_job(
                    "default", job_id, limits=runner.RunLimits(len(keys), 100, 15)
                )
            self.assertEqual((report.state, report.scanned, report.migrated), ("paused", 0, 0))
            self.assertEqual(calls, [(source_rows, "running")])
            self.assertIsNone(jobs.objects.get(pk=job_id).cursor)
            self.assertEqual([_raw(self.entry, pk) for pk in keys], originals)
            self.entry.objects.all().delete()

        for source_rows in (1, 2):
            with self.subTest(source_rows=source_rows):
                check(source_rows)

    def test_native_window_reserves_one_paced_slot_per_row(self):
        runner, _, lease = _types()
        keys = tuple(f"fixture-{i}" for i in range(4))
        for pk in keys:
            _create_source(self.entry, pk=pk, secret="synthetic")
        job_id = self._create_job()
        reservations, reads, writes = [], [], []
        reserve = runner._reserve

        def paced(*args, **kwargs):
            accepted = reserve(*args, **kwargs)
            if accepted:
                reservations.append(lease.objects.get(pk=1).next_start_at)
            return accepted

        def decrypt(backend, values):
            self.assertTrue(connections["default"].get_autocommit())
            self.assertFalse(connections["default"].in_atomic_block)
            reads.append(len(values))
            return [backend.decrypt(value) for value in values]

        def encrypt(backend, values):
            self.assertTrue(connections["default"].get_autocommit())
            self.assertFalse(connections["default"].in_atomic_block)
            writes.append(len(values))
            return [backend.encrypt(value) for value in values]

        with (
            _native_pair(decrypt=decrypt, encrypt=encrypt),
            patch.object(runner, "_reserve", paced),
        ):
            report = runner.run_job(
                "default",
                job_id,
                limits=runner.RunLimits(batch_size=4, rate_limit=50, max_duration=15),
            )
        self.assertEqual((report.state, report.scanned, report.migrated), ("scan_finished", 4, 4))
        self.assertEqual((reads, writes), ([4], [4]))
        self.assertEqual(len(reservations), 4)
        self.assertTrue(
            all(new - old >= timedelta(milliseconds=20) for old, new in pairwise(reservations))
        )

    def test_native_window_conflict_discards_prepared_suffix(self):
        runner, job, _ = _types()
        for pk in ("fixture-a", "fixture-b", "fixture-c", "fixture-d"):
            _create_source(self.entry, pk=pk, secret="synthetic")
        job_id = self._create_job()
        apply_row = runner._apply_row
        seen = []

        def observe(spec, claim, pk, cursor, *args, **kwargs):
            state = kwargs.get("prepared")
            if pk == "fixture-d":
                # The remaining window has only one ciphertext; scalar
                # fallback must observe its fresh NULL, not a stale result.
                self.assertIsNone(state)
            seen.append((pk, state is not None))
            return apply_row(spec, claim, pk, cursor, *args, **kwargs)

        def foreground():
            try:
                # A separate DB session can commit two changes while the
                # window owns only ciphertext snapshots, not row locks.
                with transaction.atomic(using="writer"):
                    with connections["writer"].cursor() as cur:
                        cur.execute("SET LOCAL lock_timeout = '2s'")
                    return (
                        self.entry.objects.using("writer")
                        .filter(pk__in=("fixture-b", "fixture-d"))
                        .update(secret=None)
                    )
            finally:
                connections.close_all()

        def encrypt(backend, values):
            with ThreadPoolExecutor(max_workers=1) as pool:
                self.assertEqual(pool.submit(foreground).result(timeout=5), 2)
            return [backend.encrypt(v) for v in values]

        with _native_pair(encrypt=encrypt), patch.object(runner, "_apply_row", observe):
            report = runner.run_job(
                "default",
                job_id,
                limits=runner.RunLimits(batch_size=4, rate_limit=100, max_duration=15),
            )
        self.assertEqual(
            (report.state, report.migrated, report.null_rows, report.scanned),
            ("scan_finished", 2, 2, 4),
        )
        self.assertEqual(job.objects.get(pk=job_id).cursor, "fixture-d")
        self.assertEqual(
            seen,
            [
                ("fixture-a", True),
                ("fixture-b", True),
                ("fixture-b", False),
                ("fixture-c", False),
                ("fixture-d", False),
            ],
        )
        self.assertIsNone(self.entry.objects.get(pk="fixture-b").secret)
        self.assertIsNone(self.entry.objects.get(pk="fixture-d").secret)

    def test_native_window_rate_refusal_after_conflict_preserves_durable_prefix(self):
        runner, job, _ = _types()
        keys = ("fixture-a", "fixture-b", "fixture-c")
        for pk in keys:
            _create_source(self.entry, pk=pk, secret="synthetic")
        last = _raw(self.entry, keys[2])
        job_id = self._create_job()
        apply_row, reserve = runner._apply_row, runner._reserve
        reservations = 0

        def foreground_conflict(spec, claim, pk, cursor, *args, **kwargs):
            if pk == keys[1]:
                self.assertIsNotNone(kwargs.get("prepared"))
                self.entry.objects.using("writer").filter(pk=pk).update(secret=None)
            return apply_row(spec, claim, pk, cursor, *args, **kwargs)

        def bounded(*args, **kwargs):
            nonlocal reservations
            reservations += 1
            return reservations <= len(keys) and reserve(*args, **kwargs)

        with (
            _native_pair(),
            patch.object(runner, "_apply_row", foreground_conflict),
            patch.object(runner, "_reserve", bounded),
            patch.object(runner, "_retry_wait", return_value=True),
        ):
            report = runner.run_job(
                "default",
                job_id,
                limits=runner.RunLimits(batch_size=3, rate_limit=100, max_duration=15),
            )
        self.assertEqual(reservations, 4)
        self.assertEqual(
            (report.state, report.last_error, report.scanned), ("paused", "conflict", 1)
        )
        self.assertEqual(job.objects.get(pk=job_id).cursor, keys[0])
        self.assertIsNone(self.entry.objects.get(pk=keys[1]).secret)
        self.assertEqual(_raw(self.entry, keys[2]), last)

    def test_native_window_pause_during_decrypt_fences_next_dispatch(self):
        runner, job, lease = _types()
        keys = ("fixture-a", "fixture-b")
        for pk in keys:
            _create_source(self.entry, pk=pk, secret="synthetic")
        originals = [_raw(self.entry, pk) for pk in keys]
        job_id = self._create_job()

        def pause():
            try:
                return runner.pause("default", job_id)
            finally:
                connections.close_all()

        def decrypt(backend, values):
            with ThreadPoolExecutor(max_workers=1) as pool:
                self.assertEqual(pool.submit(pause).result(timeout=5).state, "paused")
            return [backend.decrypt(v) for v in values]

        def forbidden(*args):
            self.fail("Provider encryption was dispatched after a durable pause.")

        limits = runner.RunLimits(batch_size=2, rate_limit=100, max_duration=15)
        with _native_pair(decrypt=decrypt, encrypt=forbidden):
            report = runner.run_job("default", job_id, limits=limits)
        self.assertEqual((report.state, report.scanned), ("paused", 0))
        self.assertIsNone(job.objects.get(pk=job_id).cursor)
        self.assertIsNone(lease.objects.get(pk=1).token)
        self.assertEqual([_raw(self.entry, pk) for pk in keys], originals)
        runner.resume("default", job_id)
        with _native_pair():
            resumed = runner.run_job("default", job_id, limits=limits)
        self.assertEqual(
            (resumed.state, resumed.scanned, resumed.migrated), ("scan_finished", 2, 2)
        )

    def test_native_window_expired_deadline_does_not_dispatch(self):
        runner, job, _ = _types()
        for pk in ("fixture-a", "fixture-b"):
            _create_source(self.entry, pk=pk, secret="synthetic")
        job_id = self._create_job()
        admitted = 0
        monotonic = runner.monotonic
        reserve = runner._reserve

        def clock():
            return monotonic() + (30 if admitted == 2 else 0)

        def stop(*args, **kwargs):
            nonlocal admitted
            accepted = reserve(*args, **kwargs)
            admitted += int(accepted)
            return accepted

        def forbidden(*args):
            self.fail("Provider work was dispatched after the deadline.")

        with (
            _native_pair(decrypt=forbidden, encrypt=forbidden),
            patch.object(AESGCMBackend, "encrypt", forbidden),
            patch.object(AESGCMBackend, "decrypt", forbidden),
            patch.object(runner, "_reserve", stop),
            patch.object(runner, "monotonic", clock),
        ):
            report = runner.run_job(
                "default",
                job_id,
                limits=runner.RunLimits(batch_size=2, rate_limit=100, max_duration=15),
            )
        self.assertEqual((admitted, report.state, report.scanned), (2, "ready", 0))
        self.assertIsNone(job.objects.get(pk=job_id).cursor)

    def test_native_window_keeps_scalar_valid_values_outside_aggregate_bound(self):
        runner, _, _ = _types()
        size = 120
        limits = runner.RunLimits(batch_size=3, rate_limit=100, max_duration=15)

        def forbidden(*args):
            self.fail("Input above the window budget reached the native pair.")

        def check(budget):
            with self.subTest(budget=budget):
                for pk in ("fixture-a", "fixture-b", "fixture-c"):
                    _create_source(self.entry, pk=pk, secret="x" * size)
                per_value = len(_raw(self.entry, "fixture-a"))

                def limited(policy, purpose, byte_cap=budget or per_value + 8):
                    return _envelope(
                        _TARGET, policy, purpose, limits=EnvelopeLimits(max_batch_bytes=byte_cap)
                    )

                job_id = self._create_job()
                statements = []
                db = connections["default"]
                accepted = []
                reserve = runner._reserve

                def pace(*args, **kwargs):
                    result = reserve(*args, **kwargs)
                    if result:
                        accepted.append(True)
                    return result

                def measure(execute, sql, params, many, context, seen=statements):
                    seen.append(sql)
                    return execute(sql, params, many, context)

                with (
                    _native_pair(decrypt=forbidden, encrypt=forbidden),
                    override_settings(DCF_FIELD_ENVELOPE_RESOLVER=limited),
                    patch.object(runner, "_reserve", pace),
                    db.execute_wrapper(measure),
                ):
                    report = runner.run_job("default", job_id, limits=limits)
                self.assertEqual(
                    (report.state, report.scanned, report.migrated), ("scan_finished", 3, 3)
                )
                self.assertEqual(
                    tuple(self.entry.objects.order_by("pk").values_list("secret", flat=True)),
                    ("x" * size,) * 3,
                )
                self.assertEqual(len(accepted), 3)
                if budget is None:
                    # Second raw value is masked by CASE in PostgreSQL, not
                    # fetched in full, and not treated as invalid ciphertext.
                    self.assertTrue(
                        any("IS NULL, pg_catalog.octet_length" in s for s in statements)
                    )
                self.entry.objects.all().delete()

        for budget in (16, None):
            check(budget)

    def test_byte_limited_scalar_conflict_discards_paid_lookahead(self):
        runner, _, _ = _types()
        keys = ("fixture-a", "fixture-b", "fixture-c")
        for pk in keys:
            _create_source(self.entry, pk=pk, secret="x" * 256)
        cap = len(_raw(self.entry, keys[0])) + 32
        job_id = self._create_job()
        accepted = 0
        reserve, encrypt = runner._reserve, AESGCMBackend.encrypt
        conflict = False

        def limited(policy, purpose):
            return _envelope(_TARGET, policy, purpose, limits=EnvelopeLimits(max_batch_bytes=cap))

        def pace(*args, **kwargs):
            nonlocal accepted
            reserved = reserve(*args, **kwargs)
            accepted += int(reserved)
            return reserved

        def foreground_conflict(backend, value):
            nonlocal conflict
            if not conflict:
                conflict = True
                self.entry.objects.using("writer").filter(pk=keys[0]).update(secret=None)
            return encrypt(backend, value)

        def forbidden(*args):
            self.fail("No two values fit the bounded window.")

        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=limited),
            _native_pair(decrypt=forbidden, encrypt=forbidden),
            patch.object(AESGCMBackend, "encrypt", foreground_conflict),
            patch.object(runner, "_reserve", pace),
        ):
            report = runner.run_job("default", job_id, limits=runner.RunLimits(3, 100, 15))
        self.assertEqual(
            (report.state, report.scanned, report.migrated, report.null_rows),
            ("scan_finished", 3, 2, 1),
        )
        self.assertTrue(conflict)
        # A, B lookahead; A conflict retry; freshly reserve B and C. The
        # discarded permit for B is not reused after A's conflict.
        self.assertEqual(accepted, 5)
        self.assertIsNone(self.entry.objects.get(pk=keys[0]).secret)

    def test_native_window_refuses_retryable_transport_without_scalar_replay(self):
        runner, job, _ = _types()
        keys = ("fixture-a", "fixture-b", "fixture-c")
        for pk in keys:
            _create_source(self.entry, pk=pk, secret="synthetic")
        originals = [_raw(self.entry, pk) for pk in keys]
        job_id = self._create_job()
        attempts = 0

        def uncertain(*args):
            nonlocal attempts
            attempts += 1
            raise BatchOperationError((), reason=BatchFailureReason.RETRYABLE_TRANSPORT)

        def scalar(*args):
            self.fail("A failed native operation was replayed as scalar.")

        limits = runner.RunLimits(batch_size=3, rate_limit=100, max_duration=15)
        with (
            _native_pair(encrypt=uncertain),
            patch.object(AESGCMBackend, "encrypt", scalar),
        ):
            report = runner.run_job("default", job_id, limits=limits)
        self.assertEqual(
            (attempts, report.state, report.last_error, report.scanned),
            (1, "paused", "transport", 0),
        )
        self.assertIsNone(job.objects.get(pk=job_id).cursor)
        self.assertEqual([_raw(self.entry, pk) for pk in keys], originals)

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
            # Keep the new holder inside the persisted pacing interval even
            # if the test process was rescheduled for >1s during handoff.
            self.assertIsNotNone(reservation)
            before_due = reservation - timedelta(milliseconds=500)
            with patch.object(runner, "_db_now", return_value=before_due):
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
                    not result.testsRun
                    or not result.wasSuccessful()
                    or bool(result.skipped)
                    or bool(result.expectedFailures)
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
