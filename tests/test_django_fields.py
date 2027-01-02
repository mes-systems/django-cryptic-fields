"""Public Django-field behavior, isolated from the bytes/Vault test settings.

Run this file with ``python -I ... sqlite`` or ``python -I ... postgresql``.
The PostgreSQL command requires a disposable loopback database; it never
falls back to SQLite or skips if the service or driver is missing.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from collections.abc import Generator
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from unittest.mock import patch

import django
from asgiref.sync import sync_to_async
from django import conf, db
from django.apps import AppConfig
from django.core import serializers
from django.core.exceptions import FieldError, SynchronousOnlyOperation, ValidationError
from django.db import models
from django.db.migrations import (
    AddField,
    AlterField,
    CreateModel,
    Migration,
    RenameField,
    RunSQL,
    SeparateDatabaseAndState,
)
from django.db.migrations.autodetector import MigrationAutodetector
from django.db.migrations.graph import MigrationGraph
from django.db.migrations.questioner import MigrationQuestioner
from django.db.migrations.state import ProjectState
from django.db.migrations.writer import MigrationWriter
from django.test import override_settings

from django_cryptic_fields import (
    AESGCMBackend,
    ConfigurationError,
    EncryptedCharField,
    EncryptedTextField,
    EnvelopeBackend,
    EnvelopeLimits,
    EnvelopeSuite,
    InvalidCiphertextError,
    KeyringSnapshot,
    RouteIdentity,
)

_APP = "dcf_fields_contract"
_POLICY = "field-contract"
_BODY = "sample.body"
_LABEL = "sample.label"
_PG_DATABASE = "dcf_fields_ci"
_PG_PASSWORD = "temporary-dcf-ci-only"
_ROUTE = RouteIdentity(EnvelopeSuite.AES_256_GCM, "test-fixture", 1)


def _envelope(
    policy: str, purpose: str, *, limits: EnvelopeLimits | None = None
) -> EnvelopeBackend:
    return EnvelopeBackend(
        policy_id=policy,
        purpose=purpose,
        keyring=KeyringSnapshot(active=_ROUTE, routes={_ROUTE: "test"}),
        backends={"test": AESGCMBackend(bytes(range(32)))},
        limits=EnvelopeLimits() if limits is None else limits,
    )


@lru_cache(maxsize=8)
def _resolve(policy: str, purpose: str) -> EnvelopeBackend:
    return _envelope(policy, purpose)


def _record_model():
    class Record(models.Model):
        body = EncryptedTextField(policy=_POLICY, purpose=_BODY, null=True, blank=True)
        label = EncryptedCharField(policy=_POLICY, purpose=_LABEL, max_length=8, blank=True)
        counter = models.IntegerField(default=0)

        class Meta:
            app_label = _APP

    return Record


def _raw(model, pk, column="body"):
    # Column names here come only from the fixed test models.
    qn = db.connection.ops.quote_name
    with db.connection.cursor() as cursor:
        cursor.execute(
            f"SELECT {qn(column)} FROM {qn(model._meta.db_table)} WHERE id = %s",
            [pk],
        )
        row = cursor.fetchone()
        assert row is not None
        return None if row[0] is None else bytes(row[0])


def _replace_raw(model, pk, value, column="body"):
    qn = db.connection.ops.quote_name
    with db.connection.cursor() as cursor:
        cursor.execute(
            f"UPDATE {qn(model._meta.db_table)} SET {qn(column)} = %s WHERE id = %s",
            [db.connection.Database.Binary(value), pk],
        )


@contextmanager
def _capture_statements() -> Generator[list[str]]:
    statements: list[str] = []

    def capture(execute, sql, params, many, context):
        # Never retain bindings (including ciphertext/plaintext) in test diagnostics.
        statements.append(str(sql).upper())
        return execute(sql, params, many, context)

    with db.connection.execute_wrapper(capture):
        yield statements


class _OrmContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.record = _record_model()
        with db.connection.schema_editor() as editor:
            editor.create_model(cls.record)

        def drop_record():
            with db.connection.schema_editor() as editor:
                editor.delete_model(cls.record)

        cls.addClassCleanup(drop_record)

    def setUp(self):
        self.record.objects.all().delete()

    def test_binary_storage_and_independent_encryption_for_bulk_values(self):
        Record = self.record
        value = "vault:v3:looks-like-ciphertext"
        # Deliberately use the exact logical character limit but >8 UTF-8 bytes.
        label = "🌍" * 8
        self.assertEqual(len(label.encode("utf-8")), 32)
        rows = [Record(body=value, label=label), Record(body=value, label=label)]
        rows += [Record(body="", label=""), Record(body=None, label="")]
        with _capture_statements() as statements:
            created = Record.objects.bulk_create(rows)
        if db.connection.vendor == "postgresql" and django.VERSION >= (6, 1):
            # Require the array-adaptation path, not only scalar bytea.
            self.assertTrue(any("UNNEST(" in sql and "BYTEA[]" in sql for sql in statements))
        first, second, empty, missing = [_raw(Record, row.pk) for row in created]
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        self.assertIsNotNone(empty)
        self.assertIsNone(missing)
        self.assertTrue(all(isinstance(token, bytes) for token in (first, second, empty)))
        self.assertNotEqual(first, second)
        self.assertFalse(any(value.encode("utf-8") in token for token in (first, second) if token))
        self.assertNotEqual(_raw(Record, created[0].pk, "label"), label.encode("utf-8"))
        self.assertEqual([row.body for row in created], [value, value, "", None])
        self.assertEqual(
            list(Record.objects.order_by("pk").values_list("body", "label")),
            [(value, label), (value, label), ("", ""), (None, "")],
        )
        self.assertEqual(Record.objects.filter(body__isnull=True).get().pk, created[-1].pk)
        self.assertEqual(Record.objects.filter(body__isnull=False).count(), 3)

        function, expected = (
            ("pg_typeof", "bytea") if db.connection.vendor == "postgresql" else ("typeof", "blob")
        )
        cast_type = "::text" if db.connection.vendor == "postgresql" else ""
        with db.connection.cursor() as cursor:
            cursor.execute(
                f"SELECT {function}(body){cast_type}, {function}(label){cast_type} "
                f"FROM {db.connection.ops.quote_name(Record._meta.db_table)} WHERE id = %s",
                [created[0].pk],
            )
            self.assertEqual(cursor.fetchone(), (expected, expected))

    def test_update_fields_and_refresh_never_replace_plaintext_in_memory(self):
        Record = self.record
        row = Record.objects.create(body="old", label="marker")
        prior = _raw(Record, row.pk)
        row.body = "new"
        row.counter = 3
        with patch.object(EnvelopeBackend, "encrypt", autospec=True) as encrypt:
            row.save(update_fields=["counter"])
            encrypt.assert_not_called()
        self.assertEqual(row.body, "new")
        self.assertEqual(_raw(Record, row.pk), prior)
        self.assertEqual(Record.objects.get(pk=row.pk).body, "old")
        row.save(update_fields=["body"])
        self.assertEqual(row.body, "new")
        self.assertNotEqual(_raw(Record, row.pk), prior)
        self.assertEqual(
            Record.objects.values("body", "counter").get(pk=row.pk), {"body": "new", "counter": 3}
        )
        row.body = "not written"
        row.refresh_from_db()
        self.assertEqual(row.body, "new")

    def test_unsupported_write_paths_fail_before_encryption_or_persistence(self):
        Record = self.record
        row = Record.objects.create(body="kept", label="kept")
        raw = _raw(Record, row.pk)
        row.body = "blocked-bulk"
        actions = (
            ("literal update", lambda: Record.objects.update(body="blocked-update"), TypeError),
            ("expression update", lambda: Record.objects.update(body=models.F("body")), TypeError),
            (
                "value expression",
                lambda: Record.objects.update(body=models.Value("blocked")),
                TypeError,
            ),
            ("bulk update", lambda: Record.objects.bulk_update([row], ["body"]), TypeError),
            (
                "raw fixture",
                lambda: Record(body="blocked-raw", label="other").save_base(raw=True),
                TypeError,
            ),
            ("nonnull clear", lambda: Record.objects.update(label=None), ValueError),
            (
                "bytes passed through model save",
                lambda: Record(body=raw, label="other").save(),
                TypeError,
            ),
            (
                "nonnull missing value",
                lambda: Record(body=None, label=None).save(),
                ValueError,
            ),
        )
        for name, run, error in actions:
            with (
                self.subTest(path=name),
                _capture_statements() as statements,
                patch.object(
                    EnvelopeBackend, "encrypt", autospec=True, side_effect=EnvelopeBackend.encrypt
                ) as encrypt,
                self.assertRaises(error),
            ):
                try:
                    run()
                finally:
                    self.assertFalse(
                        any(sql.lstrip().startswith(("INSERT", "UPDATE")) for sql in statements)
                    )
                    encrypt.assert_not_called()
        self.assertEqual(Record.objects.count(), 1)
        self.assertEqual(_raw(Record, row.pk), raw)
        self.assertEqual(Record.objects.filter(pk=row.pk).update(body=None), 1)
        self.assertIsNone(_raw(Record, row.pk))
        self.assertIsNone(Record.objects.get(pk=row.pk).body)

    def test_lookup_restrictions_and_length_validation(self):
        Record = self.record
        Record.objects.create(body="kept", label="🐈" * 8)
        for kwargs in ({"body": "kept"}, {"body__contains": "kept"}, {"body__length": 4}):
            with self.subTest(lookup=tuple(kwargs)), self.assertRaises(FieldError):
                list(Record.objects.filter(**kwargs))
        label_form = Record._meta.get_field("label").formfield()
        self.assertEqual(label_form.clean(" 🐈 "), " 🐈 ")
        with self.assertRaises(ValidationError):
            label_form.clean("🐈" * 9)
        too_long = Record(body=None, label="🐈" * 9)
        with self.assertRaises(ValidationError):
            too_long.full_clean()
        with (
            self.assertRaises(ValueError),
            patch.object(EnvelopeBackend, "encrypt", autospec=True) as encrypt,
        ):
            try:
                too_long.save()
            finally:
                encrypt.assert_not_called()
        with self.assertRaises(ValueError):
            Record(body=None, label="\ud800").save()
        # A value can satisfy max_length yet still exceed the envelope byte budget.
        # Keep the byte limit far enough below the UTF-8 size to avoid relying on the
        # exact internal codec marker length.
        with (
            override_settings(
                DCF_FIELD_ENVELOPE_RESOLVER=lambda policy, purpose: _envelope(
                    policy, purpose, limits=EnvelopeLimits(max_plaintext_bytes=24)
                )
            ),
            self.assertRaises(ValueError),
        ):
            Record(body=None, label="🐈" * 8).save()
        self.assertEqual(Record.objects.count(), 1)

    def test_system_check_distinguishes_distinct_fields_from_inherited_fields(self):
        from django.test.utils import isolate_apps

        # Do not let the additional FK model affect later ORM deletions.
        app = AppConfig(_APP, sys.modules[__name__])
        with isolate_apps(app):
            Record = _record_model()
            field = Record._meta.get_field("body")
            table_name = Record._meta.db_table

            class Proxy(Record):
                class Meta:
                    app_label = _APP
                    proxy = True

            class TableChild(Record):
                class Meta:
                    app_label = _APP

            self.assertIs(Proxy._meta.get_field("body"), field)
            self.assertIs(TableChild._meta.get_field("body"), field)
            self.assertNotIn("django_cryptic_fields.E002", [error.id for error in field.check()])

            class DuplicateFieldContext(models.Model):
                body = EncryptedTextField(policy=_POLICY, purpose=_BODY)

                class Meta:
                    app_label = _APP
                    # A database router can send an independent model to a DB
                    # that happens to use the same table and column names.
                    db_table = table_name
                    managed = False

            self.assertIn("django_cryptic_fields.E002", [error.id for error in field.check()])
            self.assertIn(
                "django_cryptic_fields.E002",
                [error.id for error in DuplicateFieldContext.check()],
            )

    def test_invalid_token_and_wrong_context_never_return_plausible_values(self):
        Record = self.record
        row = Record.objects.create(body="body-context", label="tag")
        label_token = _raw(Record, row.pk, "label")
        self.assertIsNotNone(label_token)
        for invalid in (label_token, b"not-an-envelope"):
            with self.subTest(cross_field=invalid is label_token):
                _replace_raw(Record, row.pk, invalid)
                with self.assertRaises(InvalidCiphertextError):
                    Record.objects.values_list("body", flat=True).get(pk=row.pk)
        with (
            self.assertRaises(ConfigurationError),
            override_settings(
                DCF_FIELD_ENVELOPE_RESOLVER=lambda policy, _purpose: _resolve(policy, "other")
            ),
        ):
            Record(body="do-not-store", label="tag").save()
        self.assertEqual(Record.objects.count(), 1)

    def test_serialization_omits_plaintext_and_migrations_store_configuration_names_only(self):
        Record = self.record
        sample = "secret-that-must-not-be-in-fixture"
        row = Record.objects.create(body=sample, label="tag")
        data = json.loads(serializers.serialize("json", [row]))[0]["fields"]
        self.assertEqual(data, {"counter": 0})
        field = Record._meta.get_field("body")
        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=None):
            clone = field.clone()
            serialized, imports = MigrationWriter.serialize(clone)
        self.assertIn("django_cryptic_fields.fields.EncryptedTextField", serialized)
        self.assertIn(repr(_POLICY), serialized)
        self.assertIn(repr(_BODY), serialized)
        self.assertNotIn(sample, serialized)
        self.assertNotIn("EnvelopeBackend", serialized)
        self.assertIn("import django_cryptic_fields.fields", imports)

    def test_nullable_migration_and_rename_keep_ciphertext_and_historical_context(self):
        model_name = "Migrating"
        create = Migration("0001_create", _APP)
        create.operations = [
            CreateModel(
                model_name,
                [
                    ("id", models.AutoField(primary_key=True)),
                    ("counter", models.IntegerField(default=0)),
                ],
            ),
        ]
        with db.connection.schema_editor() as editor:
            initial = create.apply(ProjectState(), editor)
        historical = initial.apps.get_model(_APP, model_name)
        self.addCleanup(self._delete_table, historical)
        prior = historical.objects.create(counter=8)
        add = Migration("0002_add", _APP)
        add.operations = [
            AddField(
                "migrating",
                "secret",
                EncryptedTextField(policy=_POLICY, purpose="migration.secret", null=True),
            ),
        ]
        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=None),
            db.connection.schema_editor() as editor,
        ):
            added = add.apply(initial, editor)
        with_secret = added.apps.get_model(_APP, model_name)
        self.assertIsNone(with_secret.objects.values_list("secret", flat=True).get(pk=prior.pk))
        self.assertIsNone(_raw(with_secret, prior.pk, "secret"))
        saved = with_secret.objects.create(secret="historical value")
        encrypted = _raw(with_secret, saved.pk, "secret")
        self.assertIsNotNone(encrypted)
        rename = Migration("0003_rename", _APP)
        rename.operations = [RenameField("migrating", "secret", "renamed")]
        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=None),
            db.connection.schema_editor() as editor,
        ):
            renamed = rename.apply(added, editor)
        final = renamed.apps.get_model(_APP, model_name)
        self.assertEqual(_raw(final, saved.pk, "renamed"), encrypted)
        self.assertEqual(
            final.objects.values_list("renamed", flat=True).get(pk=saved.pk), "historical value"
        )

        if db.connection.vendor == "postgresql":
            # Use explicit SQL + a separate state change for nullable -> required.
            # Django's ordinary AlterField can ask for a NULL write default,
            # which is not an allowed nonnullable encrypted-field write.
            backfill = final.objects.get(pk=prior.pk)
            backfill.renamed = "individual backfill"
            backfill.save(update_fields=["renamed"])
            required_field = AlterField(
                "migrating",
                "renamed",
                EncryptedTextField(policy=_POLICY, purpose="migration.secret"),
            )
            ordinary = Migration("0004_ordinary", _APP)
            ordinary.operations = [required_field]
            with (
                self.assertRaises(ValueError),
                override_settings(DCF_FIELD_ENVELOPE_RESOLVER=None),
                db.connection.schema_editor() as editor,
            ):
                ordinary.apply(renamed, editor)
            make_required = Migration("0004_require", _APP)
            table = db.connection.ops.quote_name(final._meta.db_table)
            make_required.operations = [
                SeparateDatabaseAndState(
                    database_operations=[
                        RunSQL(
                            f'ALTER TABLE {table} ALTER COLUMN "renamed" SET NOT NULL',
                            f'ALTER TABLE {table} ALTER COLUMN "renamed" DROP NOT NULL',
                        )
                    ],
                    state_operations=[required_field],
                )
            ]
            with (
                override_settings(DCF_FIELD_ENVELOPE_RESOLVER=None),
                db.connection.schema_editor() as editor,
            ):
                required = make_required.apply(renamed, editor)
            required_model = required.apps.get_model(_APP, model_name)
            self.assertEqual(_raw(required_model, saved.pk, "renamed"), encrypted)
            self.assertEqual(
                required_model.objects.values_list("renamed", flat=True).get(pk=prior.pk),
                "individual backfill",
            )
            with db.connection.cursor() as cursor:
                cursor.execute(
                    "SELECT is_nullable FROM information_schema.columns "
                    "WHERE table_schema = current_schema() AND table_name = %s AND column_name = %s",
                    [final._meta.db_table, "renamed"],
                )
                self.assertEqual(cursor.fetchone(), ("NO",))

    @staticmethod
    def _delete_table(model):
        with db.connection.schema_editor() as editor:
            editor.delete_model(model)

    def test_autodetected_one_off_default_cannot_escape_in_migration_source(self):
        from django.db.migrations.state import ModelState

        field = EncryptedTextField(policy=_POLICY, purpose="migration.nonnull")
        previous = ProjectState()
        previous.add_model(
            ModelState(_APP, "Generated", [("id", models.AutoField(primary_key=True))])
        )
        future = previous.clone()
        future.add_field(_APP, "generated", "secret", field, preserve_default=True)
        graph = MigrationGraph()
        graph.add_node((_APP, "0001_initial"), Migration("0001_initial", _APP))
        synthetic_default = "one-off-secret-synthetic-fixture"

        class Questioner(MigrationQuestioner):
            def ask_not_null_addition(self, field_name, model_name):
                return synthetic_default

        autodetector = MigrationAutodetector(previous, future, Questioner())
        with self.assertRaises(ConfigurationError) as failure:
            # Django versions may deconstruct during detection or later while
            # rendering the generated AddField; neither may serialize plaintext.
            changes = autodetector.changes(graph)
            for migration in changes[_APP]:
                MigrationWriter(migration).as_string()
        self.assertNotIn(synthetic_default, str(failure.exception))

    def test_async_orm_and_deferred_guard(self):
        Record = self.record
        row = Record.objects.create(body="before", label="initial")
        owner = threading.get_ident()
        resolver_threads = []

        def observe(policy, purpose):
            resolver_threads.append(threading.get_ident())
            return _resolve(policy, purpose)

        async def interact():
            try:
                ready = await Record.objects.aget(pk=row.pk)
                self.assertEqual(ready.body, "before")
                deferred = await Record.objects.only("id").aget(pk=row.pk)
                with self.assertRaises(SynchronousOnlyOperation):
                    _ = deferred.body
                await deferred.arefresh_from_db(fields=["body"])
                self.assertEqual(deferred.body, "before")
                deferred.body = "after"
                await deferred.asave(update_fields=["body"])
                self.assertEqual(deferred.body, "after")
                self.assertEqual(
                    [item.body async for item in Record.objects.aiterator()], ["after"]
                )
            finally:
                await sync_to_async(db.connections.close_all, thread_sensitive=True)()

        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=observe):
            asyncio.run(interact())
        self.assertTrue(resolver_threads)
        self.assertNotIn(owner, resolver_threads)
        self.assertEqual(Record.objects.get(pk=row.pk).label, "initial")

    def test_fetch_modes(self):
        from django.db.models import FETCH_PEERS, FETCH_RAISE
        from django.db.models.fetch_modes import FieldFetchBlocked

        Record = self.record
        Record.objects.create(body="first", label="tag")
        Record.objects.create(body="second", label="tag")
        rows = list(Record.objects.only("id").order_by("pk").fetch_mode(FETCH_PEERS))
        with _capture_statements() as statements:
            self.assertEqual([row.body for row in rows], ["first", "second"])
        self.assertEqual(sum(sql.startswith("SELECT") for sql in statements), 1)
        blocked = Record.objects.only("id").fetch_mode(FETCH_RAISE).first()
        self.assertIsNotNone(blocked)
        with self.assertRaises(FieldFetchBlocked):
            _ = blocked.body


class DjangoFieldTests(unittest.TestCase):
    def test_installed_wheel_on_file_backed_sqlite(self):
        # Existing tests independently configure Django and override global
        # settings. Give the ORM and its async connections an isolated app/DB.
        result = subprocess.run(
            [sys.executable, "-I", str(Path(__file__).resolve()), "sqlite"],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


def load_tests(loader, _suite, _pattern):
    return loader.loadTestsFromTestCase(DjangoFieldTests)


def _run(mode: str) -> int:
    with tempfile.TemporaryDirectory(prefix="dcf-orm-contract-") as directory:
        if mode == "postgresql":
            # Never read the default application's database URL or credentials.
            # The caller selects the port of a deliberately provisioned fixture.
            port = int(os.environ["DCF_TEST_POSTGRES_PORT"])
            if not 1024 <= port <= 65535:
                raise ValueError("Expected disposable PostgreSQL fixture port.")
            database = {
                "ENGINE": "django.db.backends.postgresql",
                "HOST": "127.0.0.1",
                "PORT": port,
                "NAME": _PG_DATABASE,
                "USER": _PG_DATABASE,
                "PASSWORD": _PG_PASSWORD,
                "OPTIONS": {"connect_timeout": 5},
            }
        elif mode == "sqlite":
            database = {
                "ENGINE": "django.db.backends.sqlite3",
                "NAME": str(Path(directory) / "fields.sqlite3"),
            }
        else:
            raise ValueError("Expected sqlite or postgresql.")

        class ContractApp(AppConfig):
            name = _APP
            path = directory

        conf.settings.configure(
            DATABASES={"default": database},
            INSTALLED_APPS=[ContractApp(_APP, sys.modules[__name__])],
            DEFAULT_AUTO_FIELD="django.db.models.AutoField",
            DCF_FIELD_ENVELOPE_RESOLVER=_resolve,
        )
        django.setup()
        try:
            if mode == "postgresql":
                with db.connection.cursor() as cursor:
                    cursor.execute("SELECT current_database(), current_user, inet_server_port()")
                    if cursor.fetchone() != (_PG_DATABASE, _PG_DATABASE, 5432):
                        raise RuntimeError("Not the disposable PostgreSQL fixture.")
            names = unittest.defaultTestLoader.getTestCaseNames(_OrmContract)
            if django.VERSION < (6, 1):
                # Older ORM versions have no fetch_mode API; the ordinary
                # deferred and async contract still runs on all supported versions.
                names.remove("test_fetch_modes")
                print("fetch_mode is available starting with Django 6.1", file=sys.stderr)
            suite = unittest.TestSuite(_OrmContract(name) for name in names)
            result = unittest.TextTestRunner(verbosity=2).run(suite)
            return int(not result.testsRun or not result.wasSuccessful() or bool(result.skipped))
        finally:
            db.connections.close_all()


if __name__ == "__main__":
    raise SystemExit(_run(sys.argv[1]))
