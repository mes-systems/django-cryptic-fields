"""Installed-wheel contract for authenticated read-only inventories on PostgreSQL."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import django
from django.apps import AppConfig
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import DatabaseError, connections, models, transaction
from django.db.migrations.executor import MigrationExecutor
from django.test import override_settings
from django.utils import timezone

from django_cryptic_fields import (
    AESGCMBackend,
    BlindIndexKeyring,
    ConfigurationError,
    EncryptedTextField,
    EnvelopeBackend,
    EnvelopeLimits,
    EnvelopeSuite,
    FernetBackend,
    KeyringSnapshot,
    RetryableTransportError,
    RouteIdentity,
)

_APP = "dcf_inventory_fixture"
_LEDGER = "dcf_maintenance"
_CONFIG = "django_cryptic_fields.maintenance.apps.MaintenanceConfig"
_PG_DB = "dcf_fields_ci"
_PG_PASSWORD = "temporary-dcf-ci-only"
_OLD = RouteIdentity(EnvelopeSuite.FERNET, "retained", 1)
_ACTIVE = RouteIdentity(EnvelopeSuite.AES_256_GCM, "active", 2)
_OTHER = RouteIdentity(EnvelopeSuite.AES_256_GCM, "other", 7)
_ROUTES = {_OLD: "old", _ACTIVE: "active", _OTHER: "other"}
_LIMIT = EnvelopeLimits(max_plaintext_bytes=256, max_token_bytes=1024)


def _envelope(policy, purpose, active=_ACTIVE):
    return EnvelopeBackend(
        policy_id=policy,
        purpose=purpose,
        keyring=KeyringSnapshot(active=active, routes=_ROUTES),
        backends={
            "old": FernetBackend(base64.urlsafe_b64encode(bytes(range(32)))),
            "active": AESGCMBackend(b"k" * 32),
            "other": AESGCMBackend(b"x" * 32),
        },
        limits=_LIMIT,
    )


def _old(policy, purpose):
    return _envelope(policy, purpose, _OLD)


def _other(policy, purpose):
    return _envelope(policy, purpose, _OTHER)


def _indexes_for(version):
    return BlindIndexKeyring(active_version=version, keys={1: b"a" * 32, 2: b"b" * 32})


def _indexes(_policy, _purpose):
    return _indexes_for(2)


def _old_indexes(_policy, _purpose):
    return _indexes_for(1)


def _models():
    class Entry(models.Model):
        ref = models.TextField(primary_key=True, db_column="Ref ID")
        value = EncryptedTextField(
            policy="inventory",
            purpose="inventory.value",
            null=True,
            blind_index="exact",
            db_column="Value Bytes",
        )
        note = EncryptedTextField(policy="inventory", purpose="inventory.note", null=True)

        class Meta:
            app_label = _APP
            db_table = "DCF Inventory Entries"

    class Event(models.Model):
        id = models.UUIDField(primary_key=True, default=uuid4)
        value = EncryptedTextField(policy="inventory", purpose="inventory.event", null=True)

        class Meta:
            app_label = _APP

    return Entry, Event


def _types():
    from django_cryptic_fields.maintenance import inventory
    from django_cryptic_fields.maintenance.models import (
        MigrationDispatch,
        MigrationJob,
        MigrationLease,
    )

    return inventory, MigrationJob, MigrationLease, MigrationDispatch


def _read(model, using, name, pk=None):
    connection = connections[using]
    quote = connection.ops.quote_name
    field = quote(model._meta.get_field(name).column)
    table = quote(model._meta.db_table)
    identity = quote(model._meta.pk.column)
    with connection.cursor() as cursor:
        if pk is None:
            cursor.execute(f"SELECT {field} FROM {table} ORDER BY {identity}")
            return tuple(None if row[0] is None else bytes(row[0]) for row in cursor.fetchall())
        cursor.execute(f"SELECT {field} FROM {table} WHERE {identity} = %s", [pk])
        return bytes(cursor.fetchone()[0])


def _replace(model, using, name, pk, data):
    connection = connections[using]
    quote = connection.ops.quote_name
    with connection.cursor() as cursor:
        cursor.execute(
            f"UPDATE {quote(model._meta.db_table)} "
            f"SET {quote(model._meta.get_field(name).column)} = %s "
            f"WHERE {quote(model._meta.pk.column)} = %s",
            [data, pk],
        )


class _InventoryContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.entry, cls.event = _models()
        with connections["default"].schema_editor() as editor:
            for model in (cls.entry, cls.event):
                editor.create_model(model)

    @classmethod
    def tearDownClass(cls):
        with connections["default"].schema_editor() as editor:
            for model in (cls.event, cls.entry):
                editor.delete_model(model)
        super().tearDownClass()

    def setUp(self):
        _, jobs, leases, dispatches = _types()
        for model in (dispatches, leases, jobs, self.entry, self.event):
            model.objects.using("default").all().delete()

    def _scope(self, field="value", model=None):
        inv, *_ = _types()
        return inv.InventoryScope((model or self.entry)._meta.label, field)

    def _scan(self, *scopes, **overrides):
        inv, *_ = _types()
        kwargs = {"batch_size": 1, "rate_limit": 100, **overrides}
        return inv.scan_inventory(
            "default", scopes or (self._scope(),), limits=inv.InventoryLimits(**kwargs)
        )

    def _command(self, *scopes, **options):
        output = StringIO()
        call_command(
            "crypto_inventory",
            database="default",
            scope=[f"{scope.model_label}.{scope.field_name}" for scope in scopes],
            stdout=output,
            **options,
        )
        return json.loads(output.getvalue())

    def test_multi_scope_route_counts_blind_versions_and_null_are_read_only(self):
        with override_settings(
            DCF_FIELD_ENVELOPE_RESOLVER=_old,
            DCF_FIELD_BLIND_INDEX_RESOLVER=_old_indexes,
        ):
            self.entry.objects.create(ref="a", value="old payload", note="old note")
        self.entry.objects.create(ref="b", value="", note="current note")
        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=_other):
            self.entry.objects.create(ref="c", value="other payload", note=None)
        self.entry.objects.create(ref="d", value=None, note=None)
        self.event.objects.create(value="UUID row")
        before = [_read(self.entry, "default", name) for name in ("value", "note")]
        report = self._command(self._scope(), self._scope("note"), self._scope(model=self.event))
        self.assertTrue(report["complete"])
        self.assertEqual(report["unreadable_rows"], 0)
        self.assertEqual(set(report["ledger"].values()), {False})
        values, notes, uuid_rows = report["scopes"]
        self.assertEqual(values["active_route"], "aes_256_gcm:active:2")
        self.assertEqual(values["inspected"], 4)
        self.assertEqual(values["null_rows"], 1)
        self.assertEqual(
            [
                tuple(count[k] for k in ("route", "vault_version", "blind_index_version", "count"))
                for count in values["routes"]
            ],
            [
                ("aes_256_gcm:active:2", None, 2, 1),
                ("aes_256_gcm:other:7", None, 2, 1),
                ("fernet:retained:1", None, 1, 1),
            ],
        )
        self.assertEqual(notes["null_rows"], 2)
        self.assertEqual(uuid_rows["inspected"], 1)
        self.assertEqual([_read(self.entry, "default", name) for name in ("value", "note")], before)
        self.assertNotIn("old payload", json.dumps(report))

    def test_forged_and_oversized_storage_are_not_counted_as_a_route(self):
        for ref in ("a", "b", "c", "d", "e"):
            self.entry.objects.create(ref=ref, value="SECRET_VALUE", note="foreign purpose")
        raw = _read(self.entry, "default", "value", "a")
        forged_outer = bytearray(raw)
        forged_outer[44 + 8] ^= 0x03  # alter the DCF route version (after the blind prefix)
        _replace(self.entry, "default", "value", "a", bytes(forged_outer))
        forged_index = bytearray(raw)
        forged_index[43] ^= 1
        _replace(self.entry, "default", "value", "b", bytes(forged_index))
        # Same route/key but foreign authenticated field context.
        _replace(
            self.entry,
            "default",
            "value",
            "c",
            raw[:44] + _read(self.entry, "default", "note", "c"),
        )
        _replace(self.entry, "default", "value", "d", b"non-dcf-SECRET_VALUE")
        _replace(self.entry, "default", "value", "e", raw + b"x" * 1024)
        output = StringIO()
        with self.assertRaisesRegex(CommandError, "unreadable"):
            call_command(
                "crypto_inventory",
                database="default",
                stdout=output,
                scope=[f"{self.entry._meta.label}.value"],
            )
        report = json.loads(output.getvalue())
        self.assertTrue(report["complete"])
        self.assertEqual(report["unreadable_rows"], 5)
        self.assertEqual(report["scopes"][0]["routes"], [])
        self.assertNotIn("SECRET_VALUE", output.getvalue())

    def test_snapshot_is_consistent_across_fields_and_ignores_no_unseen_live_writes(self):
        inv, *_ = _types()
        self.entry.objects.create(ref="b", value="before b", note="b note")
        self.entry.objects.create(ref="c", value="before c", note="c note")
        before_count = 0
        authenticate = inv._authenticate

        def update_during_read(storage, envelope, raw):
            nonlocal before_count
            if before_count == 0:
                with connections["writer"].cursor() as cursor:
                    cursor.execute("SET lock_timeout = '500ms'")
                with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=_old):
                    self.entry.objects.using("writer").create(
                        ref="a",
                        value="inserted before cursor",
                        note="new old note",
                    )
                    writer = self.entry.objects.using("writer").get(pk="c")
                    writer.note = "concurrent old write"
                    writer.save(using="writer", update_fields=["note"])
                self.entry.objects.using("writer").filter(pk="c").delete()
            before_count += 1
            return authenticate(storage, envelope, raw)

        with patch.object(inv, "_authenticate", side_effect=update_during_read):
            snapshot = self._scan(self._scope(), self._scope("note"))
        self.assertTrue(snapshot.complete)
        self.assertEqual(before_count, 4)
        self.assertEqual([scope.inspected for scope in snapshot.scopes], [2, 2])
        self.assertTrue(
            all(scope.routes[0].route == "aes_256_gcm:active:2" for scope in snapshot.scopes)
        )
        self.assertTrue(all(len(scope.routes) == 1 for scope in snapshot.scopes))
        # A new snapshot sees the late old writer; neither the first snapshot
        # nor an exhausted migration cursor can authorize retirement.
        fresh = self._scan(self._scope(), self._scope("note"))
        self.assertEqual([scope.inspected for scope in fresh.scopes], [2, 2])
        self.assertTrue(
            all(
                any(count.route == "fernet:retained:1" for count in scope.routes)
                for scope in fresh.scopes
            )
        )

    def test_all_relations_pinned_before_snapshot_without_blocking_ordinary_writes(self):
        default = connections["default"]
        self.entry.objects.create(ref="first", value="first scope")
        event_table = default.ops.quote_name(self.event._meta.db_table)
        event_inserted = False

        def commit_before_pin(execute, sql, params, many, context):
            nonlocal event_inserted
            if sql.startswith("LOCK TABLE") and event_table in sql and not event_inserted:
                event_inserted = True
                self.event.objects.using("writer").create(value="committed before lock")
            return execute(sql, params, many, context)

        with default.execute_wrapper(commit_before_pin):
            report = self._scan(self._scope(), self._scope(model=self.event))
        self.assertTrue(event_inserted)
        self.assertTrue(report.complete)
        self.assertEqual([scope.inspected for scope in report.scopes], [1, 1])

    def test_truncate_cannot_erase_later_scope_or_ledger_during_snapshot(self):
        inv, _, leases, _ = _types()
        self.entry.objects.create(ref="first", value="first scope")
        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=_old):
            self.event.objects.create(value="old must remain visible")
        leases.objects.create(
            job_id=uuid4(), token=uuid4(), expires_at=timezone.now() + timedelta(days=1)
        )
        writer = connections["writer"]
        event_table = writer.ops.quote_name(self.event._meta.db_table)
        ledger_table = writer.ops.quote_name(leases._meta.db_table)
        authenticate = inv._authenticate
        inv_snapshot = inv._check_snapshot
        blocked = []

        def cannot_truncate(table):
            # One independent PostgreSQL session, with a deterministic lock
            # conflict timeout, rather than a racing wall-clock sleep.
            with writer.cursor() as cursor:
                cursor.execute("SET lock_timeout = '500ms'")
                try:
                    cursor.execute(f"TRUNCATE {table}")
                except DatabaseError as error:
                    state = getattr(error.__cause__, "sqlstate", None) or getattr(
                        error.__cause__, "pgcode", None
                    )
                    self.assertEqual(state, "55P03")
                    blocked.append(table)

        def at_first_read(db):
            if ledger_table not in blocked:
                cannot_truncate(ledger_table)
            inv_snapshot(db)

        def during_first_scope(storage, envelope, raw):
            if event_table not in blocked:
                cannot_truncate(event_table)
            return authenticate(storage, envelope, raw)

        with (
            patch.object(inv, "_check_snapshot", side_effect=at_first_read),
            patch.object(inv, "_authenticate", side_effect=during_first_scope),
        ):
            report = self._scan(self._scope(), self._scope(model=self.event))
        self.assertEqual(blocked, [ledger_table, event_table])
        self.assertTrue(report.complete)
        self.assertEqual(report.scopes[1].inspected, 1)
        self.assertEqual(report.scopes[1].routes[0].route, "fernet:retained:1")
        self.assertIsNotNone(report.ledger)
        self.assertTrue(report.ledger.live_lease)
        with writer.cursor() as cursor:
            cursor.execute(f"TRUNCATE {event_table}, {ledger_table}")
        self.assertEqual(self.event.objects.count(), 0)
        self.assertEqual(leases.objects.count(), 0)

    def test_optional_ledger_cannot_be_substituted_after_pre_snapshot_lock_timeout(self):
        _, _, leases, _ = _types()
        self.entry.objects.create(ref="a", value="available")
        default = connections["default"]
        writer = connections["writer"]
        table = writer.ops.quote_name(leases._meta.db_table)
        with default.cursor() as cursor:
            cursor.execute("SET lock_timeout = '500ms'")
        try:
            with transaction.atomic(using="writer"), writer.cursor() as cursor:
                cursor.execute(f"LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE")
                report = self._scan()
            self.assertTrue(report.complete)
            self.assertEqual(report.scopes[0].inspected, 1)
            self.assertIsNone(report.ledger)
            with default.cursor() as cursor:
                cursor.execute("SHOW lock_timeout")
                self.assertEqual(cursor.fetchone(), ("500ms",))
        finally:
            with default.cursor() as cursor:
                cursor.execute("RESET lock_timeout")

    def test_exact_row_budget_uses_lookahead_and_caps_all_scopes(self):
        self.entry.objects.create(ref="a", value="one", note="one")
        self.entry.objects.create(ref="b", value="two", note="two")
        exact = self._scan(self._scope(), max_rows=2)
        self.assertTrue(exact.complete)
        self.assertEqual(exact.scopes[0].inspected, 2)
        partial = self._scan(self._scope(), self._scope("note"), max_rows=1)
        self.assertFalse(partial.complete)
        self.assertEqual([scope.inspected for scope in partial.scopes], [1, 0])
        self.assertEqual(
            [scope.stop_reason for scope in partial.scopes], ["row_limit", "row_limit"]
        )
        output = StringIO()
        with self.assertRaisesRegex(CommandError, "incomplete"):
            call_command(
                "crypto_inventory",
                database="default",
                max_rows="1",
                scope=[f"{self.entry._meta.label}.value"],
                stdout=output,
            )
        self.assertFalse(json.loads(output.getvalue())["complete"])
        self.assertTrue(self._command(self._scope(), max_rows="10000")["complete"])

    def test_cooperative_deadline_cannot_report_late_authentication_as_complete(self):
        inv, *_ = _types()
        self.entry.objects.create(ref="a", value="one")
        instant = 1.0
        authenticate = inv._authenticate

        def late(*args):
            nonlocal instant
            instant += 2
            return authenticate(*args)

        with (
            patch.object(inv, "monotonic", lambda: instant),
            patch.object(inv, "_authenticate", side_effect=late),
        ):
            report = self._scan(max_duration=1)
        self.assertFalse(report.complete)
        self.assertEqual(report.scopes[0].inspected, 1)
        self.assertEqual(report.scopes[0].stop_reason, "deadline")

    def test_provider_outage_never_counts_header_and_stops_the_scope(self):
        inv, *_ = _types()
        self.entry.objects.create(ref="a", value="one")
        self.entry.objects.create(ref="b", value="two")
        with patch.object(
            inv, "_authenticate", side_effect=RetryableTransportError("SECRET_PROVIDER_BODY")
        ) as failed:
            report = self._scan()
        self.assertFalse(report.complete)
        self.assertEqual(report.unreadable_rows, 1)
        self.assertEqual(report.scopes[0].unavailable_rows, 1)
        self.assertEqual(report.scopes[0].routes, ())
        self.assertEqual(report.scopes[0].stop_reason, "backend_unavailable")
        self.assertEqual(failed.call_count, 1)
        self.assertNotIn("SECRET_PROVIDER_BODY", repr(report))

    def test_optional_ledger_pending_errors_claims_and_missing_schema_are_explicit(self):
        _, jobs, leases, dispatches = _types()
        job_id = uuid4()
        jobs.objects.create(id=job_id, state="paused", last_error="backend_unavailable")
        leases.objects.create(
            job_id=job_id, token=uuid4(), expires_at=timezone.now() + timedelta(minutes=1)
        )
        dispatches.objects.create(
            job_id=job_id,
            batch_start_scanned=0,
            publication_id=uuid4(),
            next_dispatch_at=timezone.now(),
            batch_size=1,
            rate_limit=1,
            max_in_flight=1,
            max_duration=1,
            attempts=1,
        )
        self.assertTrue(self._scan().complete)  # empty is scoped, not retired
        report = self._scan().ledger
        assert report is not None
        self.assertTrue(report.unsettled_jobs)
        self.assertTrue(report.unresolved_errors)
        self.assertTrue(report.live_lease)
        self.assertFalse(report.expired_lease)
        self.assertTrue(report.reserved_batches)
        self.assertTrue(report.scheduled_plans)
        leases.objects.update(expires_at=timezone.now() - timedelta(minutes=1))
        old = self._scan().ledger
        assert old is not None
        self.assertFalse(old.live_lease)
        self.assertTrue(old.expired_lease)
        table = connections["default"].ops.quote_name(dispatches._meta.db_table)
        with connections["default"].cursor() as cursor:
            cursor.execute(f'ALTER TABLE {table} RENAME TO "inventory_unknown_ledger_fixture"')
        try:
            missing = self._scan()
            self.assertTrue(missing.complete)
            self.assertIsNone(missing.ledger)
        finally:
            with connections["default"].cursor() as cursor:
                cursor.execute(f'ALTER TABLE "inventory_unknown_ledger_fixture" RENAME TO {table}')

    def test_non_bypass_role_cannot_report_rls_filtered_rows(self):
        from django_cryptic_fields.maintenance.row import MigrationStorageError

        self.entry.objects.create(ref="a", value="hidden")
        db = connections["default"]
        table = db.ops.quote_name(self.entry._meta.db_table)
        with db.cursor() as cursor:
            cursor.execute("CREATE ROLE dcf_inventory_limited")
            cursor.execute(f"GRANT SELECT ON {table} TO dcf_inventory_limited")
            cursor.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            cursor.execute(f"CREATE POLICY dcf_inventory_hide ON {table} USING (false)")
            cursor.execute("SET ROLE dcf_inventory_limited")
        try:
            self.assertEqual(self.entry.objects.count(), 0)
            with self.assertRaises(MigrationStorageError):
                self._scan()
        finally:
            with db.cursor() as cursor:
                cursor.execute("RESET ROLE")
                cursor.execute(f"DROP POLICY dcf_inventory_hide ON {table}")
                cursor.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
                cursor.execute(f"REVOKE SELECT ON {table} FROM dcf_inventory_limited")
                cursor.execute("DROP ROLE dcf_inventory_limited")
        self.assertEqual(self._scan().scopes[0].inspected, 1)

    def test_refuses_unsafe_pks_and_duplicate_scopes(self):
        self.entry.objects.create(ref="SECRET_PK".ljust(1025, "a"), value="large pk")
        with self.assertRaises(ConfigurationError) as error:
            self._scan()
        self.assertNotIn("SECRET_PK", str(error.exception))
        inv, *_ = _types()
        with self.assertRaises(ConfigurationError):
            self._scan(self._scope(), inv.InventoryScope(self.entry._meta.label_lower, "value"))

    def test_requires_real_table_pk_and_refuses_ambient_transaction(self):
        with transaction.atomic(using="default"), self.assertRaises(ConfigurationError):
            self._scan()
        db = connections["default"]
        with db.cursor() as cursor:
            cursor.execute("BEGIN READ ONLY")
            try:
                with self.assertRaises(ConfigurationError):
                    self._scan()
                cursor.execute("SHOW transaction_read_only")
                self.assertEqual(cursor.fetchone(), ("on",))
            finally:
                cursor.execute("ROLLBACK")
        table = db.ops.quote_name(self.entry._meta.db_table)
        with db.cursor() as cursor:
            cursor.execute(
                "SELECT conname FROM pg_catalog.pg_constraint "
                "WHERE conrelid = pg_catalog.to_regclass(%s) AND contype = 'p'",
                [table],
            )
            pkey = db.ops.quote_name(cursor.fetchone()[0])
            cursor.execute(f"ALTER TABLE {table} DROP CONSTRAINT {pkey}")
        try:
            with self.assertRaisesRegex(ConfigurationError, "declared single-column PK"):
                self._scan()
        finally:
            with db.cursor() as cursor:
                cursor.execute(f'ALTER TABLE {table} ADD CONSTRAINT {pkey} PRIMARY KEY ("Ref ID")')

    def test_refuses_debug_sql_and_inventory_provider_cannot_write_snapshot(self):
        inv, *_ = _types()
        self.entry.objects.create(ref="a", value="one")
        db = connections["default"]
        with override_settings(DEBUG=True), self.assertRaisesRegex(ConfigurationError, "SQL debug"):
            self._scan()
        authenticate = inv._authenticate

        def observe(storage, envelope, raw):
            with db.cursor() as cursor:
                cursor.execute("SHOW transaction_read_only")
                self.assertEqual(cursor.fetchone(), ("on",))
            return authenticate(storage, envelope, raw)

        with patch.object(inv, "_authenticate", side_effect=observe):
            self.assertTrue(self._scan().complete)
        with db.cursor() as cursor:
            cursor.execute("SHOW transaction_read_only")
            self.assertEqual(cursor.fetchone(), ("off",))


def _run(mode):
    from django import conf

    with tempfile.TemporaryDirectory() as directory:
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
            raise ValueError("Expected an inventory fixture mode.")

        class ContractApp(AppConfig):
            name = _APP
            path = directory

        conf.settings.configure(
            DATABASES={"default": config.copy(), "writer": config.copy()},
            INSTALLED_APPS=[ContractApp(_APP, sys.modules[__name__]), _CONFIG],
            MIGRATION_MODULES={_APP: None},
            DEFAULT_AUTO_FIELD="django.db.models.AutoField",
            USE_TZ=True,
            DCF_FIELD_ENVELOPE_RESOLVER=_envelope,
            DCF_FIELD_BLIND_INDEX_RESOLVER=_indexes,
        )
        django.setup()
        if mode == "sqlite":
            inv, *_ = _types()
            try:
                inv.scan_inventory("default", (inv.InventoryScope("fixture.Entry", "value"),))
            except ConfigurationError as exc:
                assert "requires PostgreSQL" in str(exc)
                assert connections["default"].introspection.table_names() == []
                return 0
            return 1
        db = connections["default"]
        try:
            with db.cursor() as cursor:
                cursor.execute("SELECT current_database(), current_user, inet_server_port()")
                if cursor.fetchone() != (_PG_DB, _PG_DB, 5432):
                    raise RuntimeError("Not the disposable PostgreSQL fixture.")
            with redirect_stdout(StringIO()):
                call_command("migrate", _LEDGER, database="default", verbosity=0, interactive=False)
            try:
                suite = unittest.defaultTestLoader.loadTestsFromTestCase(_InventoryContract)
                result = unittest.TextTestRunner(verbosity=2).run(suite)
                return int(
                    not result.testsRun
                    or not result.wasSuccessful()
                    or bool(result.skipped)
                    or bool(result.expectedFailures)
                )
            finally:
                MigrationExecutor(db).migrate([(_LEDGER, None)])
        finally:
            connections.close_all()


class OptionalInventoryTests(unittest.TestCase):
    def test_sqlite_refusal(self):
        result = subprocess.run(
            [sys.executable, "-I", str(Path(__file__).resolve()), "sqlite"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


def load_tests(loader, _suite, _pattern):
    return loader.loadTestsFromTestCase(OptionalInventoryTests)


if __name__ == "__main__":
    raise SystemExit(_run(sys.argv[1]))
