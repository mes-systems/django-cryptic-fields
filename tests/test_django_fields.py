"""Public Django-field behavior, isolated from the bytes/Vault test settings.

Run this file with ``python -I ... sqlite`` or ``python -I ... postgresql``.
The PostgreSQL command requires a disposable loopback database; it never
falls back to SQLite or skips if the service or driver is missing.
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from collections.abc import Generator
from contextlib import contextmanager
from decimal import Decimal, Inexact, Rounded, localcontext
from functools import lru_cache
from pathlib import Path
from unittest.mock import patch

import django
from asgiref.sync import sync_to_async
from django import conf, db, forms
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
from django.db.migrations.state import ModelState, ProjectState
from django.db.migrations.writer import MigrationWriter
from django.test import override_settings

from django_cryptic_fields import (
    AESGCMBackend,
    ConfigurationError,
    EncryptedBigIntegerField,
    EncryptedBinaryField,
    EncryptedCharField,
    EncryptedDecimalField,
    EncryptedEmailField,
    EncryptedFloatField,
    EncryptedIntegerField,
    EncryptedJSONField,
    EncryptedSmallIntegerField,
    EncryptedTextField,
    EncryptedURLField,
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
        label_token = _raw(Record, created[0].pk, "label")
        self.assertNotEqual(label_token, label.encode("utf-8"))
        # Verify the durable D.0 wire independently of the field decoder.
        assert first is not None and label_token is not None
        self.assertTrue(
            _resolve(_POLICY, _BODY).decrypt(first) == b"DCF-field:text\x01" + value.encode("utf-8")
        )
        self.assertTrue(
            _resolve(_POLICY, _LABEL).decrypt(label_token)
            == b"DCF-field:text\x01" + label.encode("utf-8")
        )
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
        with self.assertRaises(ValidationError) as failure:
            label_form.clean("🐈" * 9)
        params = failure.exception.error_list[0].params
        assert params is not None
        self.assertEqual(params["limit_value"], 8)
        self.assertEqual(params["show_value"], 9)
        self.assertNotIn("🐈" * 9, str(failure.exception.args))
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


def _typed_record_model():
    class TypedRecord(models.Model):
        binary = EncryptedBinaryField(
            policy=_POLICY, purpose="typed.binary", max_length=24, null=True
        )
        email = EncryptedEmailField(policy=_POLICY, purpose="typed.email", null=True)
        url = EncryptedURLField(policy=_POLICY, purpose="typed.url", null=True)
        payload = EncryptedJSONField(policy=_POLICY, purpose="typed.payload", null=True)
        small = EncryptedSmallIntegerField(policy=_POLICY, purpose="typed.small", null=True)
        integer = EncryptedIntegerField(policy=_POLICY, purpose="typed.integer", null=True)
        big = EncryptedBigIntegerField(policy=_POLICY, purpose="typed.big", null=True)
        ratio = EncryptedFloatField(policy=_POLICY, purpose="typed.ratio", null=True)
        amount = EncryptedDecimalField(
            policy=_POLICY, purpose="typed.amount", max_digits=12, decimal_places=4, null=True
        )

        class Meta:
            app_label = _APP

    return TypedRecord


class _TypedOrmContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()

        cls.record = _typed_record_model()
        with db.connection.schema_editor() as editor:
            editor.create_model(cls.record)
        cls.addClassCleanup(_OrmContract._delete_table, cls.record)

    def setUp(self):
        self.record.objects.all().delete()

    def test_bulk_roundtrip_and_storage_for_every_type(self):
        Record = self.record
        values = {
            "binary": b"\x00\xffDCF-envelope-example\x00\x80",
            "email": "Case.Sensitive@Example.NET",
            "url": "https://Example.test/Case%2fPath?q=A#B",
            "payload": {"nested": [None, False, 0, 0.0, "☃"], "fixture": "distinct-json-marker"},
            "small": -32768,
            "integer": -2147483648,
            "big": -9223372036854775808,
            "ratio": -0.0,
            "amount": Decimal("-0.0000"),
        }
        with _capture_statements() as statements:
            first, second = Record.objects.bulk_create([Record(**values), Record(**values)])
        if db.connection.vendor == "postgresql" and django.VERSION >= (6, 1):
            # Require actual bytea[] adaptation for all nine fields together.
            self.assertTrue(
                any("UNNEST(" in sql and sql.count("BYTEA[]") == 9 for sql in statements)
            )
        self.assertEqual(first.amount.as_tuple(), Decimal("-0.0000").as_tuple())
        for column, value in values.items():
            with self.subTest(field=column):
                loaded = Record.objects.values_list(column, flat=True).get(pk=first.pk)
                self.assertIs(type(loaded), type(value))
                self.assertEqual(loaded, value)
                a = _raw(Record, first.pk, column)
                b = _raw(Record, second.pk, column)
                self.assertIsNotNone(a)
                self.assertIsNotNone(b)
                # Avoid printing envelope bytes in failure output.
                self.assertTrue(a != b)
        loaded = Record.objects.get(pk=first.pk)
        self.assertEqual(
            [type(item) for item in loaded.payload["nested"]], [type(None), bool, int, float, str]
        )
        self.assertEqual(math.copysign(1, loaded.ratio), -1)
        self.assertEqual(loaded.amount.as_tuple(), Decimal("-0.0000").as_tuple())

        for column, marker in {
            "binary": b"DCF-envelope-example",
            "email": b"Case.Sensitive@Example.NET",
            "url": b"https://Example.test/Case%2fPath?q=A#B",
            "payload": b"distinct-json-marker",
        }.items():
            with self.subTest(field=column):
                token = _raw(Record, first.pk, column)
                assert token is not None
                self.assertFalse(marker in token)

        function, expected = (
            ("pg_typeof", "bytea") if db.connection.vendor == "postgresql" else ("typeof", "blob")
        )
        cast_type = "::text" if db.connection.vendor == "postgresql" else ""
        qn = db.connection.ops.quote_name
        columns = ", ".join(f"{function}({qn(name)}){cast_type}" for name in values)
        with db.connection.cursor() as cursor:
            cursor.execute(
                f"SELECT {columns} FROM {qn(Record._meta.db_table)} WHERE id = %s", [first.pk]
            )
            self.assertEqual(cursor.fetchone(), (expected,) * len(values))
        self.assertEqual(json.loads(serializers.serialize("json", [loaded]))[0]["fields"], {})

    def test_numeric_extremes_and_decimal_context_independence(self):
        Record = self.record
        with localcontext() as context:
            context.prec = 1
            context.traps[Inexact] = True
            context.traps[Rounded] = True
            amount = Decimal("87654321.2300")
            row = Record.objects.create(
                small=32767,
                integer=2147483647,
                big=9223372036854775807,
                ratio=math.ulp(0.0),
                amount=amount,
            )
            loaded = Record.objects.get(pk=row.pk)
            self.assertEqual(
                (loaded.small, loaded.integer, loaded.big), (32767, 2147483647, 9223372036854775807)
            )
            self.assertEqual(loaded.ratio, math.ulp(0.0))
            self.assertEqual(loaded.amount.as_tuple(), amount.as_tuple())
            row.amount = Decimal("1.20E+4")
            row.save(update_fields=["amount"])
            row.refresh_from_db(fields=["amount"])
            self.assertEqual(row.amount.as_tuple(), Decimal("1.20E+4").as_tuple())

    def test_empty_values_are_not_null_and_json_scalar_types_survive(self):
        Record = self.record
        rows = [
            Record(binary=b"", email="", url="", payload=value)
            for value in (False, 0, 0.0, "", [], {}, None)
        ]
        Record.objects.bulk_create(rows)
        self.assertEqual(Record.objects.filter(payload__isnull=True).get().pk, rows[-1].pk)
        self.assertEqual(Record.objects.filter(payload__isnull=False).count(), 6)
        actual = list(Record.objects.order_by("pk").values_list("payload", flat=True))
        self.assertEqual(actual, [False, 0, 0.0, "", [], {}, None])
        self.assertEqual(
            [type(value) for value in actual], [bool, int, float, str, list, dict, type(None)]
        )
        for column in ("binary", "email", "url"):
            with self.subTest(field=column):
                self.assertIsNotNone(_raw(Record, rows[0].pk, column))
        self.assertEqual(
            Record.objects.values_list("binary", "email", "url").get(pk=rows[0].pk), (b"", "", "")
        )
        self.assertIsNone(_raw(Record, rows[-1].pk, "payload"))

    def test_invalid_values_rejected_before_cipher_or_database_write(self):
        Record = self.record
        marker = "secret-fixture-must-not-leak"

        class IntSubclass(int):
            pass

        class DictSubclass(dict):
            pass

        cyclic = []
        cyclic.append(cyclic)
        deep = []
        for _ in range(64):
            deep = [deep]
        examples = (
            ("binary", "over byte length", b"x" * 25),
            ("binary", "bytes-like input", bytearray(b"abc")),
            ("email", "invalid syntax", marker),
            ("email", "non-string", b"name@example.net"),
            ("url", "missing scheme", "example.net/" + marker),
            ("url", "invalid hostname", "https://-invalid.example/" + marker),
            ("small", "upper overflow", 32768),
            ("small", "lower overflow", -32769),
            ("integer", "upper overflow", 2147483648),
            ("integer", "lower overflow", -2147483649),
            ("integer", "bool", True),
            ("integer", "int subclass", IntSubclass(1)),
            ("big", "upper overflow", 9223372036854775808),
            ("big", "lower overflow", -9223372036854775809),
            ("ratio", "integer", 1),
            ("ratio", "infinity", float("inf")),
            ("ratio", "NaN", float("nan")),
            ("amount", "text", "87654321.2300"),
            ("amount", "float", 1.0),
            ("amount", "NaN", Decimal("NaN")),
            ("amount", "integer digit budget", Decimal("999999999.0")),
            ("amount", "scale budget", Decimal("1.23450")),
            ("payload", "non-string key", {1: marker}),
            ("payload", "dict subclass", DictSubclass(value=marker)),
            ("payload", "tuple", [marker, ()]),
            ("payload", "custom object", [marker, object()]),
            ("payload", "nan", [marker, float("nan")]),
            ("payload", "infinity", [marker, float("inf")]),
            ("payload", "cycle", cyclic),
            ("payload", "depth", deep),
        )
        # Only the invalid field is non-NULL; an earlier valid field is not
        # expected to have been prepared as part of the same model save.
        for name, case, value in examples:
            with (
                self.subTest(field=name, case=case),
                _capture_statements() as statements,
                patch.object(EnvelopeBackend, "encrypt", autospec=True) as encrypt,
            ):
                with self.assertRaises((TypeError, ValueError)) as failure:
                    Record.objects.create(**{name: value})
                encrypt.assert_not_called()
                self.assertFalse(
                    any(sql.lstrip().startswith(("INSERT", "UPDATE")) for sql in statements)
                )
                self.assertNotIn(marker, str(failure.exception.args))
                self.assertIsNone(failure.exception.__cause__)
                self.assertIsNone(failure.exception.__context__)
        self.assertEqual(Record.objects.count(), 0)

    def test_authenticated_json_rejects_malformed_or_wrong_codec_payloads(self):
        Record = self.record
        row = Record.objects.create(payload={"keep": True})
        envelope = _resolve(_POLICY, "typed.payload")
        marker = b"DCF-field:json\x01"
        cases = {
            "wrong codec": b"DCF-field:binary\x01" + b'{"valid":1}',
            "wrong version": b"DCF-field:json\x02" + b'{"valid":1}',
            "duplicate key": marker + b'{"fixture-key":[{"secret":"secret-fixture","secret":2}]}',
            "non-standard constant": marker + b"[NaN]",
            "float overflow": marker + b"[1e999]",
            "float underflow": marker + b"[1e-10000]",
            "negative float underflow": marker + b"[-1e-10000]",
            "literal JSON null": marker + b"null",
            "depth overflow": marker + b"[" * 65 + b"0" + b"]" * 65,
            "invalid UTF-8": marker + b'["secret-fixture\xff"]',
            "escaped surrogate": marker + b'["secret-fixture\\ud800"]',
        }
        for case, plaintext in cases.items():
            with self.subTest(case=case):
                _replace_raw(Record, row.pk, envelope.encrypt(plaintext), "payload")
                with self.assertRaises(InvalidCiphertextError) as failure:
                    Record.objects.values_list("payload", flat=True).get(pk=row.pk)
                self.assertNotIn("secret-fixture", str(failure.exception.args))
                self.assertIsNone(failure.exception.__cause__)
                self.assertIsNone(failure.exception.__context__)
        for text, expected in (
            (b"0e-10000", 0.0),
            (b"-0e-10000", -0.0),
            (b"5e-324", math.ulp(0.0)),
            (b"-5e-324", -math.ulp(0.0)),
        ):
            with self.subTest(case=text):
                _replace_raw(Record, row.pk, envelope.encrypt(marker + text), "payload")
                loaded = Record.objects.values_list("payload", flat=True).get(pk=row.pk)
                self.assertIs(type(loaded), float)
                self.assertEqual(loaded, expected)
                self.assertEqual(math.copysign(1, loaded), math.copysign(1, expected))
        token = envelope.encrypt(marker + b'{"valid":1}')
        _replace_raw(Record, row.pk, token[:-1] + bytes([token[-1] ^ 1]), "payload")
        with self.assertRaises(InvalidCiphertextError):
            Record.objects.get(pk=row.pk)

    def test_authenticated_address_payloads_must_also_be_valid(self):
        Record = self.record
        row = Record.objects.create(email="Name@Example.NET", url="https://Example.test/")
        for name, value in (("email", b"not-an-address"), ("url", b"example.test/no-scheme")):
            with self.subTest(field=name):
                envelope = _resolve(_POLICY, f"typed.{name}")
                _replace_raw(Record, row.pk, envelope.encrypt(b"DCF-field:text\x01" + value), name)
                with self.assertRaises(InvalidCiphertextError):
                    Record.objects.values_list(name, flat=True).get(pk=row.pk)

    def test_typed_fields_keep_binding_configuration_in_historical_state(self):
        Record = self.record
        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=None):
            state = ProjectState()
            state.add_model(ModelState.from_model(Record))
            historical = state.apps.get_model(_APP, "TypedRecord")
            for field in Record._meta.local_fields[1:]:
                restored = historical._meta.get_field(field.name)
                self.assertIs(type(restored), type(field))
                self.assertEqual(restored.deconstruct(), field.deconstruct())
                serialized, imports = MigrationWriter.serialize(restored)
                self.assertIn(f"django_cryptic_fields.fields.{type(field).__name__}", serialized)
                self.assertIn(repr(_POLICY), serialized)
                self.assertIn(repr(f"typed.{field.name}"), serialized)
                self.assertNotIn("EnvelopeBackend", serialized)
                self.assertIn("import django_cryptic_fields.fields", imports)
            self.assertEqual(historical._meta.get_field("email").max_length, 254)
            self.assertEqual(historical._meta.get_field("url").max_length, 200)
        row = historical.objects.create(amount=Decimal("12.3400"), payload={"value": None})
        reference = Record.objects.get(pk=row.pk)
        self.assertEqual(reference.amount.as_tuple(), Decimal("12.3400").as_tuple())
        self.assertEqual(reference.payload, {"value": None})

    def test_nonnullable_json_rejects_none_before_encrypting(self):
        class RequiredJSON(models.Model):
            objects = models.Manager()
            payload = EncryptedJSONField(policy=_POLICY, purpose="typed.required_json")

            class Meta:
                app_label = _APP

        with db.connection.schema_editor() as editor:
            editor.create_model(RequiredJSON)
        self.addCleanup(_OrmContract._delete_table, RequiredJSON)
        with (
            patch.object(EnvelopeBackend, "encrypt", autospec=True) as encrypt,
            self.assertRaises(ValueError),
        ):
            try:
                RequiredJSON.objects.create(payload=None)
            finally:
                encrypt.assert_not_called()
        self.assertFalse(RequiredJSON.objects.exists())

    def test_json_gives_neither_plaintext_lookups_nor_unbound_writes(self):
        Record = self.record
        row = Record.objects.create(payload={"keep": True})
        token = _raw(Record, row.pk, "payload")
        for lookup in (
            {"payload": {"keep": True}},
            {"payload__has_key": "keep"},
            {"payload__keep": True},
        ):
            with self.subTest(lookup=tuple(lookup)), self.assertRaises(FieldError):
                list(Record.objects.filter(**lookup))
        row.payload = {"blocked": True}
        operations = (
            ("literal", lambda: Record.objects.update(payload={"blocked": True})),
            ("expression", lambda: Record.objects.update(payload=models.F("payload"))),
            ("bulk", lambda: Record.objects.bulk_update([row], ["payload"])),
        )
        for name, operation in operations:
            with self.subTest(path=name), patch.object(EnvelopeBackend, "encrypt") as encrypt:
                with self.assertRaises(TypeError):
                    operation()
                encrypt.assert_not_called()
        self.assertTrue(token == _raw(Record, row.pk, "payload"))

    def test_model_form_preserves_typed_values_and_redacts_validation_errors(self):
        Record = self.record
        Form = forms.modelform_factory(Record, fields=("email", "url", "payload"))
        address = "Person@Example.NET"
        url = "https://Example.test/Case%2fPath"
        valid = Form({"email": address, "url": url, "payload": "false"})
        self.assertTrue(valid.is_valid())
        row = valid.save()
        stored = Record.objects.get(pk=row.pk)
        self.assertEqual((stored.email, stored.url), (address, url))
        self.assertIs(stored.payload, False)

        marker = "secret-fixture-must-not-leak"
        invalid = Form(
            {
                "email": marker,
                "url": f"example.test/{marker}",
                "payload": '{"dup": "' + marker + '", "dup": 2}',
            }
        )
        self.assertFalse(invalid.is_valid())
        errors = invalid.errors.as_data()
        self.assertEqual(set(errors), {"email", "url", "payload"})
        for column, failures in errors.items():
            with self.subTest(field=column):
                for failure in failures:
                    self.assertNotIn(marker, str(failure.args))
                    self.assertNotIn(marker, str(failure.params))
                    self.assertIsNone(failure.__cause__)
                    self.assertIsNone(failure.__context__)

    def test_numeric_formset_persists_exact_representation_changes(self):
        Record = self.record
        row = Record.objects.create(ratio=0.0, amount=Decimal("1.23"))
        FormSet = forms.modelformset_factory(Record, fields=("ratio", "amount"), extra=0)

        def formset(ratio, amount):
            return FormSet(
                {
                    "form-TOTAL_FORMS": "1",
                    "form-INITIAL_FORMS": "1",
                    "form-0-id": str(row.pk),
                    "form-0-ratio": ratio,
                    "form-0-amount": amount,
                },
                queryset=Record.objects.filter(pk=row.pk),
            )

        edited = formset("-0.0", "1.230")
        self.assertTrue(edited.is_valid())
        self.assertEqual(set(edited.forms[0].changed_data), {"ratio", "amount"})
        self.assertEqual(len(edited.save()), 1)
        row.refresh_from_db()
        self.assertEqual(math.copysign(1, row.ratio), -1)
        self.assertEqual(row.amount.as_tuple(), Decimal("1.230").as_tuple())
        prior = [_raw(Record, row.pk, name) for name in ("ratio", "amount")]

        noop = formset("-0.0", "1.230")
        disabled = formset("42.5", "99.001")
        for field in ("ratio", "amount"):
            disabled.forms[0].fields[field].disabled = True
        for candidate in (noop, disabled):
            self.assertTrue(candidate.is_valid())
            self.assertEqual(candidate.forms[0].changed_data, [])
            self.assertEqual(candidate.save(), [])
        self.assertTrue(prior == [_raw(Record, row.pk, name) for name in ("ratio", "amount")])

    def test_json_form_roundtrip_respects_canonical_size_and_exact_numbers(self):
        field = self.record._meta.get_field("payload").formfield()
        compact = "[" + ",".join(['"☃"'] * 20) + "]"
        budget = len(b"DCF-field:json\x01") + len(compact.encode("utf-8"))
        # A compact lexical number can require more bytes after decoding to
        # binary64 and rendering as JSON. Require the admissible compact
        # output, not merely the incoming text, to fit the same byte budget.
        expands = "[" + ",".join(["1e-4"] * 24) + "]"
        with (
            patch("django_cryptic_fields.fields._JSON_LIMIT", budget),
            patch("django_cryptic_fields._field_codecs._JSON_LIMIT", budget),
        ):
            with self.subTest(case="compact roundtrip"):
                logical = field.clean(compact)
                self.assertEqual(logical, ["☃"] * 20)
                rendered = field.prepare_value(logical)
                self.assertEqual(field.clean(rendered), logical)
                self.assertFalse(field.has_changed(logical, rendered))
            with self.subTest(case="canonical expansion"), self.assertRaises(ValidationError):
                field.clean(expands)

        for bad in ("1e-10000", "-1e-10000", '"bad\x00control"'):
            with self.subTest(case=repr(bad)), self.assertRaises(ValidationError):
                field.clean(bad)
        for text, value in ((r'"\u0000"', "\x00"), (r'["\u0000"]', ["\x00"])):
            with self.subTest(case=text):
                self.assertEqual(field.clean(text), value)
                self.assertEqual(field.clean(field.prepare_value(value)), value)
        for text, expected in (
            ("0e-10000", 0.0),
            ("-0e-10000", -0.0),
            ("5e-324", math.ulp(0.0)),
            ("-5e-324", -math.ulp(0.0)),
        ):
            with self.subTest(case=text):
                parsed = field.clean(text)
                self.assertIs(type(parsed), float)
                self.assertEqual(parsed, expected)
                self.assertEqual(math.copysign(1, parsed), math.copysign(1, expected))
        # Distinguish exact JSON types and ±0.0 in form changes. Object key
        # ordering alone does not require rewriting a semantically equal row.
        self.assertTrue(field.has_changed(False, "0"))
        self.assertTrue(field.has_changed(0, "0.0"))
        self.assertTrue(field.has_changed({"n": 0.0}, '{"n":-0.0}'))
        self.assertFalse(field.has_changed({"n": 0.0, "b": False}, '{"b":false,"n":0.0}'))

    def test_default_numeric_json_forms_enforce_null_and_redact_range_errors(self):
        for name in ("small", "integer", "big", "ratio", "amount", "payload"):
            with self.subTest(field=name):
                definition = self.record._meta.get_field(name)
                _, _, args, kwargs = definition.deconstruct()
                field_type = type(definition)
                required = field_type(*args, **{**kwargs, "null": False, "blank": True}).formfield()
                optional = field_type(*args, **{**kwargs, "null": True, "blank": True}).formfield()
                assert required is not None and optional is not None
                with self.assertRaises(ValidationError):
                    required.clean("")
                self.assertIsNone(optional.clean(""))

        for name, bits in (("small", 16), ("integer", 32), ("big", 64)):
            field = self.record._meta.get_field(name).formfield()
            bound = 1 << (bits - 1)
            self.assertEqual(field.clean(str(bound - 1)), bound - 1)
            self.assertEqual(field.clean(str(-bound)), -bound)
            for rejected, limit in (
                ("987654321012345678901234567890", bound - 1),
                ("-987654321012345678901234567890", -bound),
            ):
                with self.subTest(field=name, limit=limit):
                    with self.assertRaises(ValidationError) as failure:
                        field.clean(rejected)
                    error = failure.exception
                    for part in (error, *error.error_list):
                        self.assertNotIn(rejected, str(part.args))
                        self.assertNotIn(rejected, str(getattr(part, "params", None)))
                        self.assertIsNone(part.__cause__)
                        self.assertIsNone(part.__context__)
                    params = error.error_list[0].params
                    assert params is not None
                    self.assertEqual(params["limit_value"], limit)
                    self.assertIn(str(limit), " ".join(error.messages))

    def test_invalid_later_bulk_batch_rolls_back_earlier_write(self):
        Record = self.record
        # batch_size=1 forces an actual earlier INSERT. Validation failure
        # in a later batch must not leave the first row behind.
        with _capture_statements() as statements, self.assertRaises(ValueError):
            Record.objects.bulk_create(
                [Record(payload={"valid": True}), Record(ratio=float("nan"))], batch_size=1
            )
        self.assertEqual(sum(sql.lstrip().startswith("INSERT") for sql in statements), 1)
        self.assertEqual(Record.objects.count(), 0)

    def test_async_typed_writes_and_refresh_use_orm(self):
        Record = self.record

        async def interact():
            try:
                row = await Record.objects.acreate(
                    binary=b"\x00\xff", payload={"n": None}, amount=Decimal("2.00")
                )
                row.amount = Decimal("2.10")
                await row.asave(update_fields=["amount"])
                row.amount = Decimal(0)
                await row.arefresh_from_db()
                self.assertEqual(row.amount.as_tuple(), Decimal("2.10").as_tuple())
                self.assertEqual((row.binary, row.payload), (b"\x00\xff", {"n": None}))
            finally:
                await sync_to_async(db.connections.close_all, thread_sensitive=True)()

        asyncio.run(interact())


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
            suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(_TypedOrmContract))
            result = unittest.TextTestRunner(verbosity=2).run(suite)
            return int(not result.testsRun or not result.wasSuccessful() or bool(result.skipped))
        finally:
            db.connections.close_all()


if __name__ == "__main__":
    raise SystemExit(_run(sys.argv[1]))
