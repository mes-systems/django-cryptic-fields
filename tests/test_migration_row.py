"""E.0 row migration contract on a disposable installed-wheel database.

Run with `python -I tests/test_migration_row.py postgresql` using the same
explicit loopback fixture as the Django field gate. Default discovery launches
only the SQLite refusal proof and does not request any database credentials.
"""

from __future__ import annotations

import base64
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import django
from django import conf
from django.db import connections, models, transaction
from django.test import override_settings

from django_cryptic_fields import (
    AESGCMBackend,
    BlindIndexKeyring,
    ConfigurationError,
    EncryptedBinaryField,
    EncryptedDecimalField,
    EncryptedJSONField,
    EncryptedTextField,
    EnvelopeBackend,
    EnvelopeLimits,
    EnvelopeSuite,
    FernetBackend,
    InvalidCiphertextError,
    KeyringSnapshot,
    RetryableTransportError,
    RouteIdentity,
)
from django_cryptic_fields.blind_indexes import find_blind_matches
from django_cryptic_fields.maintenance.row import (
    MigrationStorageError,
    RowMigration,
    RowOutcome,
    _migrate_row,
    _validate_spec,
    inspect_row,
    migrate_row,
)

_DB = "default"
_APP = "dcf_migration_row_fixture"
_POLICY = "row-migration-fixture"
_SOURCE = RouteIdentity(EnvelopeSuite.FERNET, "retained", 1)
_TARGET = RouteIdentity(EnvelopeSuite.AES_256_GCM, "active", 2)
_OTHER = RouteIdentity(EnvelopeSuite.AES_256_GCM, "different", 7)
_ROUTES = {_SOURCE: "source", _TARGET: "target", _OTHER: "other"}
_BODY = "row.body"
_MONEY = "row.decimal"
_JSON = "row.json"
_BLOB = "row.blob"
_TEXT_BODY = "text.row.body"
_INDEX_KEYS = BlindIndexKeyring(
    active_version=1, keys={1: b"index-synthetic-material".ljust(32, b".")}
)


def _envelope(
    policy: str,
    purpose: str,
    route: RouteIdentity = _TARGET,
    *,
    limits: EnvelopeLimits | None = None,
) -> EnvelopeBackend:
    return EnvelopeBackend(
        policy_id=policy,
        purpose=purpose,
        keyring=KeyringSnapshot(active=route, routes=_ROUTES),
        backends={
            "source": FernetBackend(base64.urlsafe_b64encode(bytes(range(32)))),
            "target": AESGCMBackend(b"target-synthetic-material".ljust(32, b".")),
            "other": AESGCMBackend(b"other-synthetic-material".ljust(32, b".")),
        },
        limits=EnvelopeLimits() if limits is None else limits,
    )


def _resolver(policy: str, purpose: str) -> EnvelopeBackend:
    return _envelope(policy, purpose)


def _source_resolver(policy: str, purpose: str) -> EnvelopeBackend:
    return _envelope(policy, purpose, _SOURCE)


def _index_resolver(_policy: str, _purpose: str) -> BlindIndexKeyring:
    return _INDEX_KEYS


def _models():
    class Row(models.Model):
        ref = models.UUIDField(primary_key=True, default=uuid4, db_column="Row UUID")
        body = EncryptedTextField(
            policy=_POLICY, purpose=_BODY, null=True, blind_index="exact", db_column="Body Bytes"
        )
        money = EncryptedDecimalField(
            policy=_POLICY, purpose=_MONEY, max_digits=16, decimal_places=4, null=True
        )
        payload = EncryptedJSONField(policy=_POLICY, purpose=_JSON, null=True)
        blob = EncryptedBinaryField(policy=_POLICY, purpose=_BLOB, null=True)

        class Meta:
            app_label = _APP
            db_table = "DCF E0 UUID Rows"

    class TextRow(models.Model):
        code = models.CharField(max_length=128, primary_key=True)
        body = EncryptedTextField(policy=_POLICY, purpose=_TEXT_BODY, null=True)

        class Meta:
            app_label = _APP
            db_table = "DCF E0 Text Rows"

    class Ledger(models.Model):
        written = models.BooleanField(default=False)

        class Meta:
            app_label = _APP
            db_table = "DCF E0 Fixture Ledger"

    return Row, TextRow, Ledger


def _raw(model, pk, name="body"):
    # All identifiers and data in this fixture are synthetic, local metadata.
    connection = connections[_DB]
    quote = connection.ops.quote_name
    field = model._meta.get_field(name)
    sql = f"SELECT {quote(field.column)} FROM {quote(model._meta.db_table)} WHERE {quote(model._meta.pk.column)} = %s"
    with connection.cursor() as cursor:
        cursor.execute(sql, [pk])
        row = cursor.fetchone()
        assert row is not None
        return None if row[0] is None else bytes(row[0])


def _write_fixture(model, pk, name, token):
    connection = connections[_DB]
    quote = connection.ops.quote_name
    field = model._meta.get_field(name)
    sql = f"UPDATE {quote(model._meta.db_table)} SET {quote(field.column)} = %s WHERE {quote(model._meta.pk.column)} = %s"
    with connection.cursor() as cursor:
        cursor.execute(sql, [token, pk])
        assert cursor.rowcount == 1


@contextmanager
def _capture_operations(operations):
    connection = connections[_DB]

    def capture(execute, sql, params, many, context):
        # Record only statement categories and transaction state, never binds.
        text = str(sql).upper()
        if 'FROM "DCF E0 UUID ROWS"' in text:
            stage = "data-lock" if "FOR UPDATE" in text else "read"
            operations.append((stage, connection.in_atomic_block))
        if text.startswith('UPDATE "DCF E0 UUID ROWS"'):
            operations.append(("write", connection.in_atomic_block))
        return execute(sql, params, many, context)

    with connection.execute_wrapper(capture):
        yield


class _RowContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.Row, cls.TextRow, cls.Ledger = _models()
        with connections[_DB].schema_editor() as editor:
            for model in (cls.Row, cls.TextRow, cls.Ledger):
                editor.create_model(model)

    @classmethod
    def tearDownClass(cls):
        with connections[_DB].schema_editor() as editor:
            for model in (cls.Ledger, cls.TextRow, cls.Row):
                editor.delete_model(model)
        super().tearDownClass()

    def setUp(self):
        for model in (self.Ledger, self.TextRow, self.Row):
            model.objects.all().delete()

    def _spec(self, field="body", model=None):
        return RowMigration(self.Row if model is None else model, field, _DB, _SOURCE, _TARGET)

    def _create_source(self, **kwargs):
        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=_source_resolver):
            return self.Row.objects.create(**kwargs)

    def test_exact_value_decoding_and_blind_prefix_survive_cross_backend_migration(self):
        amount = Decimal("-0.0000")
        row = self._create_source(body="Example 🧪", money=amount, blob=b"\x00\xff")
        # A noncanonical but readable authenticated JSON payload must remain
        # exact across logical route migration, not be reserialized.
        json_payload = b'DCF-field:json\x01{ "preserved" : [1, null], "bool": true }'
        _write_fixture(
            self.Row,
            row.pk,
            "payload",
            _envelope(_POLICY, _JSON, _SOURCE).encrypt(json_payload),
        )
        before = _raw(self.Row, row.pk)
        assert before is not None
        # V1 blind layout has format bytes, normalization mode, uint32
        # version and a full SHA-256 tag. Observe it independently of field
        # or maintenance helpers.
        prefix = before[:44]
        self.assertEqual(prefix[:7], b"DCF-bi\x01")
        original = _envelope(_POLICY, _BODY, _SOURCE).decrypt(before[44:])
        self.assertTrue(original.startswith(prefix))
        with override_settings(DCF_FIELD_BLIND_INDEX_RESOLVER=None):
            for field in ("body", "money", "blob", "payload"):
                spec = self._spec(field)
                self.assertIs(inspect_row(spec, row.pk), RowOutcome.NEEDS_MIGRATION)
                self.assertIs(migrate_row(spec, row.pk), RowOutcome.MIGRATED)
        after = _raw(self.Row, row.pk)
        assert after is not None
        self.assertEqual(after[:44], prefix)
        self.assertNotEqual(before[44:], after[44:])
        self.assertEqual(_envelope(_POLICY, _BODY).decrypt(after[44:]), original)
        json_token = _raw(self.Row, row.pk, "payload")
        assert json_token is not None
        self.assertEqual(_envelope(_POLICY, _JSON).decrypt(json_token), json_payload)
        again = self.Row.objects.get(pk=row.pk)
        self.assertEqual(again.money.as_tuple(), amount.as_tuple())
        self.assertEqual(again.blob, b"\x00\xff")
        self.assertEqual(again.payload, {"preserved": [1, None], "bool": True})
        (blind,) = find_blind_matches(self.Row.objects.all(), "body", "Example 🧪")
        self.assertEqual((blind.pk, blind.value), (row.pk, "Example 🧪"))

    def test_scope_and_non_source_outcomes_never_encrypt_or_change_database(self):
        current = self.Row.objects.create(body="current")
        null = self.Row.objects.create(body=None)
        with override_settings(
            DCF_FIELD_ENVELOPE_RESOLVER=lambda policy, purpose: _envelope(policy, purpose, _OTHER)
        ):
            other = self.Row.objects.create(body="other route")
        missing = uuid4()
        before = [_raw(self.Row, row.pk) for row in (current, null, other)]
        spec = self._spec()
        with patch.object(
            EnvelopeBackend, "encrypt", side_effect=AssertionError("unexpected write")
        ):
            for pk, outcome in (
                (current.pk, RowOutcome.ALREADY_TARGET),
                (null.pk, RowOutcome.NULL),
                (missing, RowOutcome.MISSING),
                (other.pk, RowOutcome.OTHER_ROUTE),
            ):
                with self.subTest(outcome=outcome):
                    self.assertIs(inspect_row(spec, pk), outcome)
                    self.assertIs(migrate_row(spec, pk), outcome)
        self.assertEqual([_raw(self.Row, row.pk) for row in (current, null, other)], before)
        self.assertFalse(self.Row.objects.filter(pk=missing).exists())

    def test_dry_run_and_explicit_active_target_never_write_or_fall_back(self):
        row = self._create_source(body="source")
        before = _raw(self.Row, row.pk)
        spec = self._spec()
        operations = []
        with (
            patch.object(
                EnvelopeBackend, "encrypt", side_effect=AssertionError("unexpected write")
            ),
            _capture_operations(operations),
        ):
            self.assertIs(inspect_row(spec, row.pk), RowOutcome.NEEDS_MIGRATION)
            with (
                override_settings(DCF_FIELD_ENVELOPE_RESOLVER=_source_resolver),
                self.assertRaises(ConfigurationError),
            ):
                migrate_row(spec, row.pk)
        self.assertEqual(operations, [("read", False)])
        self.assertEqual(_raw(self.Row, row.pk), before)
        with patch.object(
            AESGCMBackend, "encrypt", side_effect=RetryableTransportError("fixture secret marker")
        ) as writer:
            with self.assertRaises(RetryableTransportError) as failure:
                migrate_row(spec, row.pk)
            self.assertEqual(writer.call_count, 1)
        self.assertNotIn("fixture secret marker", str(failure.exception))
        self.assertIsNone(failure.exception.__context__)
        self.assertEqual(_raw(self.Row, row.pk), before)

    def test_scan_preflight_validates_writer_without_table_reads_or_provider_crypto(self):
        spec = self._spec()
        operations = []
        with (
            patch.object(EnvelopeBackend, "encrypt", side_effect=AssertionError("write")),
            patch.object(EnvelopeBackend, "decrypt", side_effect=AssertionError("decrypt")),
            _capture_operations(operations),
        ):
            _validate_spec(spec)
            with (
                override_settings(DCF_FIELD_ENVELOPE_RESOLVER=_source_resolver),
                self.assertRaises(ConfigurationError),
            ):
                _validate_spec(spec)
        self.assertEqual(operations, [])

    def test_foreign_malformed_and_oversized_values_never_pass_classification(self):
        row = self._create_source(body=None)
        spec = self._spec("payload")
        invalid = (
            b"not an envelope",
            _envelope(_POLICY, "unrelated.field").encrypt(b'DCF-field:json\x01{"code":41}'),
            _envelope(_POLICY, _JSON).encrypt(b"DCF-field:text\x01not a JSON codec"),
        )
        for token in invalid:
            with self.subTest(case=invalid.index(token)):
                _write_fixture(self.Row, row.pk, "payload", token)
                with patch.object(EnvelopeBackend, "encrypt", side_effect=AssertionError("write")):
                    for command in (inspect_row, migrate_row):
                        with self.assertRaises(InvalidCiphertextError):
                            command(spec, row.pk)
                self.assertEqual(_raw(self.Row, row.pk, "payload"), token)
        oversized = b"x" * 257
        _write_fixture(self.Row, row.pk, "payload", oversized)

        def limited(policy, purpose):
            return _envelope(policy, purpose, limits=EnvelopeLimits(max_token_bytes=256))

        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=limited),
            patch.object(
                EnvelopeBackend, "decrypt", side_effect=AssertionError("decrypt oversized")
            ),
            self.assertRaises(InvalidCiphertextError),
        ):
            migrate_row(spec, row.pk)
        self.assertEqual(_raw(self.Row, row.pk, "payload"), oversized)

    def test_quoted_text_primary_key_selects_only_the_bound_row(self):
        pk = "fixture O'Reilly; -- value"
        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=_source_resolver):
            wanted = self.TextRow.objects.create(pk=pk, body="selected")
            untouched = self.TextRow.objects.create(pk="different", body="neighbor")
        neighbor = _raw(self.TextRow, untouched.pk)
        spec = self._spec(model=self.TextRow)
        self.assertIs(migrate_row(spec, pk), RowOutcome.MIGRATED)
        self.assertEqual(self.TextRow.objects.get(pk=wanted.pk).body, "selected")
        self.assertEqual(_raw(self.TextRow, untouched.pk), neighbor)
        self.assertIs(inspect_row(spec, untouched.pk), RowOutcome.NEEDS_MIGRATION)

    def test_refuses_unsafe_transaction_debug_alias_and_pk_before_provider(self):
        spec = self._spec()
        row = self._create_source(body="before")
        connection = connections[_DB]
        operations = []
        calls = []

        def unexpected(*_args):
            calls.append(True)
            raise AssertionError("resolver called before safe preflight")

        with (
            override_settings(DCF_FIELD_ENVELOPE_RESOLVER=unexpected),
            _capture_operations(operations),
        ):
            with transaction.atomic(using=_DB), self.assertRaises(ConfigurationError):
                migrate_row(spec, row.pk)
            connection.set_autocommit(False)
            try:
                with self.assertRaises(ConfigurationError):
                    inspect_row(spec, row.pk)
            finally:
                connection.rollback()
                connection.set_autocommit(True)
            with override_settings(DEBUG=True), self.assertRaises(ConfigurationError):
                migrate_row(spec, row.pk)
            with self.assertRaises(ConfigurationError):
                migrate_row(spec, "malformed UUID")
            with self.assertRaises(ConfigurationError):
                migrate_row(
                    RowMigration(self.Row, "body", "not-configured", _SOURCE, _TARGET), row.pk
                )
            with self.assertRaises(ConfigurationError):
                RowMigration(self.Row, "body", _DB, _SOURCE, _SOURCE)
            with self.assertRaises(ConfigurationError):
                RowMigration(self.Row, "ref", _DB, _SOURCE, _TARGET)
            text_scope = self._spec(model=self.TextRow)
            for unsafe_pk in ("\0", "\ud800", "e" * 16385):
                with self.assertRaises(ConfigurationError) as failure:
                    migrate_row(text_scope, unsafe_pk)
                self.assertIsNone(failure.exception.__context__)
        self.assertEqual(operations, [])
        self.assertEqual(calls, [])
        self.assertEqual(self.Row.objects.get(pk=row.pk).body, "before")

    def test_explicit_sql_begin_refused_before_any_resolver_or_crypto(self):
        row = self._create_source(body="before")
        spec = self._spec()
        before = _raw(self.Row, row.pk)
        connection = connections[_DB]

        with connection.cursor() as cursor:
            cursor.execute("BEGIN")
            try:
                self.assertTrue(connection.get_autocommit())
                self.assertFalse(connection.in_atomic_block)
                with patch("django_cryptic_fields.maintenance.row._resolve_envelope") as resolve:
                    with self.assertRaises(ConfigurationError):
                        _validate_spec(spec)
                    for operation in (inspect_row, migrate_row):
                        with self.assertRaises(ConfigurationError):
                            operation(spec, row.pk)
                    resolve.assert_not_called()
            finally:
                cursor.execute("ROLLBACK")
        self.assertEqual(_raw(self.Row, row.pk), before)
        self.assertIs(inspect_row(spec, row.pk), RowOutcome.NEEDS_MIGRATION)

    def test_resolver_leaving_explicit_sql_transaction_is_refused_before_storage_or_crypto(self):
        row = self._create_source(body="before")
        spec = self._spec()
        before = _raw(self.Row, row.pk)
        operations = []

        def begin_in_resolver(policy, purpose):
            with connections[_DB].cursor() as cursor:
                cursor.execute("BEGIN")
            return _resolver(policy, purpose)

        for operation in (inspect_row, migrate_row):
            try:
                with (
                    override_settings(DCF_FIELD_ENVELOPE_RESOLVER=begin_in_resolver),
                    patch.object(EnvelopeBackend, "decrypt") as decrypt,
                    patch.object(EnvelopeBackend, "encrypt") as encrypt,
                    _capture_operations(operations),
                ):
                    with self.assertRaises(ConfigurationError):
                        operation(spec, row.pk)
                    decrypt.assert_not_called()
                    encrypt.assert_not_called()
            finally:
                with connections[_DB].cursor() as cursor:
                    cursor.execute("ROLLBACK")
        self.assertEqual(operations, [])
        self.assertEqual(_raw(self.Row, row.pk), before)

    def test_provider_and_field_configuration_is_resolved_without_locks_and_rechecked(self):
        row = self._create_source(body="before")
        before = _raw(self.Row, row.pk)
        observations = []

        def changes_writer(policy, purpose):
            observations.append(connections[_DB].in_atomic_block)
            active = _TARGET if len(observations) == 1 else _SOURCE
            return _envelope(policy, purpose, active)

        with override_settings(DCF_FIELD_ENVELOPE_RESOLVER=changes_writer):
            self.assertIs(migrate_row(self._spec(), row.pk), RowOutcome.POLICY_CHANGED)
        self.assertEqual(observations, [False, False])
        self.assertEqual(_raw(self.Row, row.pk), before)

    def test_configuration_replacement_at_job_fence_causes_no_update(self):
        row = self._create_source(body="before")
        before = _raw(self.Row, row.pk)
        spec = self._spec()
        observations = []
        override = override_settings(DCF_FIELD_ENVELOPE_RESOLVER=_source_resolver)
        try:
            with _capture_operations(observations):
                self.assertIs(
                    _migrate_row(spec, row.pk, lock_job=override.enable),
                    RowOutcome.POLICY_CHANGED,
                )
        finally:
            override.disable()
        self.assertEqual(observations, [("read", False)])
        self.assertEqual(_raw(self.Row, row.pk), before)

    def test_fence_and_ledger_run_under_same_transaction_and_rollback_the_replacement(self):
        row = self._create_source(body="before")
        before = _raw(self.Row, row.pk)
        ledger = self.Ledger.objects.create()
        spec = self._spec()
        observations = []

        class Stale(RuntimeError):
            pass

        def stale():
            raise Stale("fixture lost its lease")

        with _capture_operations(observations), self.assertRaises(Stale):
            _migrate_row(spec, row.pk, lock_job=stale)
        self.assertEqual(observations, [("read", False)])
        self.assertEqual(_raw(self.Row, row.pk), before)

        def gate():
            self.assertTrue(connections[_DB].in_atomic_block)
            self.Ledger.objects.select_for_update().get(pk=ledger.pk)
            observations.append(("job-fence", True))

        def checkpoint(outcome):
            self.assertIs(outcome, RowOutcome.MIGRATED)
            self.assertTrue(connections[_DB].in_atomic_block)
            self.assertNotEqual(_raw(self.Row, row.pk), before)
            self.Ledger.objects.filter(pk=ledger.pk).update(written=True)

        def fail_checkpoint(outcome):
            checkpoint(outcome)
            raise Stale("fixture checkpoint fault")

        observations.clear()
        with _capture_operations(observations), self.assertRaises(Stale):
            _migrate_row(spec, row.pk, lock_job=gate, record=fail_checkpoint)
        self.assertEqual(
            observations,
            [
                ("read", False),
                ("job-fence", True),
                ("data-lock", True),
                ("write", True),
                ("read", True),
                ("read", True),
            ],
        )
        self.assertFalse(self.Ledger.objects.get(pk=ledger.pk).written)
        self.assertEqual(_raw(self.Row, row.pk), before)
        self.assertIs(
            _migrate_row(spec, row.pk, lock_job=gate, record=checkpoint), RowOutcome.MIGRATED
        )
        self.assertTrue(self.Ledger.objects.get(pk=ledger.pk).written)
        self.assertIs(inspect_row(spec, row.pk), RowOutcome.ALREADY_TARGET)

    @contextmanager
    def _installed_trigger(self, timing, body):
        # This is fixed local fixture DDL, not the public migration input.
        with connections[_DB].cursor() as cursor:
            cursor.execute(
                f"CREATE FUNCTION fixture_trigger_fn() RETURNS trigger LANGUAGE plpgsql "
                f"AS $$ BEGIN {body} END $$"
            )
        try:
            with connections[_DB].cursor() as cursor:
                cursor.execute(
                    f"CREATE TRIGGER fixture_storage_trigger {timing} UPDATE "
                    'ON "DCF E0 UUID Rows" FOR EACH ROW '
                    "EXECUTE FUNCTION fixture_trigger_fn()"
                )
            try:
                yield
            finally:
                with connections[_DB].cursor() as cursor:
                    cursor.execute('DROP TRIGGER fixture_storage_trigger ON "DCF E0 UUID Rows"')
        finally:
            with connections[_DB].cursor() as cursor:
                cursor.execute("DROP FUNCTION fixture_trigger_fn()")

    def test_trigger_preserve_and_after_rewrite_rollback_row_and_ledger(self):
        row = self._create_source(body="before")
        before = _raw(self.Row, row.pk)
        spec = self._spec()
        ledger = self.Ledger.objects.create()
        observed = []

        def gate():
            self.Ledger.objects.filter(pk=ledger.pk).update(written=True)

        def checkpoint(outcome):
            observed.append(outcome)

        cases = (
            (
                "BEFORE",
                'NEW."Body Bytes" := OLD."Body Bytes"; RETURN NEW;',
            ),
            (
                "AFTER",
                (
                    'IF pg_trigger_depth() = 1 THEN UPDATE "DCF E0 UUID Rows" '
                    'SET "Body Bytes" = NULL WHERE "Row UUID" = NEW."Row UUID"; '
                    "END IF; RETURN NULL;"
                ),
            ),
        )
        for timing, body in cases:
            with self.subTest(timing=timing):
                with self._installed_trigger(timing, body):
                    with self.assertRaises(MigrationStorageError) as failure:
                        _migrate_row(spec, row.pk, lock_job=gate, record=checkpoint)
                    self.assertFalse(failure.exception.retryable)
                    self.assertIsNone(failure.exception.__cause__)
                    self.assertIsNone(failure.exception.__context__)
                    self.assertNotIn("Body Bytes", str(failure.exception))
                self.assertEqual(observed, [])
                self.assertFalse(self.Ledger.objects.get(pk=ledger.pk).written)
                self.assertEqual(_raw(self.Row, row.pk), before)
                self.assertIs(inspect_row(spec, row.pk), RowOutcome.NEEDS_MIGRATION)

        # A harmless immediate trigger may coexist with the migration.
        with self._installed_trigger("BEFORE", "RETURN NEW;"):
            self.assertIs(_migrate_row(spec, row.pk, record=checkpoint), RowOutcome.MIGRATED)
        self.assertEqual(observed, [RowOutcome.MIGRATED])
        self.assertIs(inspect_row(spec, row.pk), RowOutcome.ALREADY_TARGET)

    def test_deferred_user_trigger_cannot_invalidate_committed_success(self):
        row = self._create_source(body="before")
        before = _raw(self.Row, row.pk)
        spec = self._spec()
        ledger = self.Ledger.objects.create()

        with connections[_DB].cursor() as cursor:
            cursor.execute(
                "CREATE FUNCTION fixture_deferred_rewrite() RETURNS trigger LANGUAGE plpgsql "
                'AS $$ BEGIN IF NEW."Body Bytes" IS NOT NULL THEN UPDATE "DCF E0 UUID Rows" '
                'SET "Body Bytes" = NULL WHERE "Row UUID" = NEW."Row UUID"; '
                "END IF; RETURN NULL; END $$"
            )
        try:
            with connections[_DB].cursor() as cursor:
                cursor.execute(
                    'CREATE CONSTRAINT TRIGGER fixture_deferred AFTER UPDATE ON "DCF E0 UUID Rows" '
                    "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
                    "EXECUTE FUNCTION fixture_deferred_rewrite()"
                )
            try:
                with self.assertRaises(MigrationStorageError) as failure:
                    _migrate_row(
                        spec,
                        row.pk,
                        lock_job=lambda: self.Ledger.objects.filter(pk=ledger.pk).update(
                            written=True
                        ),
                        record=lambda _: self.fail("deferred mutation must not record success"),
                    )
                self.assertFalse(failure.exception.retryable)
                self.assertIsNone(failure.exception.__context__)
                self.assertEqual(_raw(self.Row, row.pk), before)
                self.assertFalse(self.Ledger.objects.get(pk=ledger.pk).written)
            finally:
                with connections[_DB].cursor() as cursor:
                    cursor.execute('DROP TRIGGER fixture_deferred ON "DCF E0 UUID Rows"')
        finally:
            with connections[_DB].cursor() as cursor:
                cursor.execute("DROP FUNCTION fixture_deferred_rewrite()")
        self.assertIs(inspect_row(spec, row.pk), RowOutcome.NEEDS_MIGRATION)

    def test_foreground_can_commit_during_crypto_and_conflict_is_not_overwritten(self):
        row = self._create_source(body="before")
        spec = self._spec()
        worker_at_encrypt = threading.Event()
        writer_committed = threading.Event()
        foreground_id = threading.get_ident()
        observations = []
        original_encrypt = AESGCMBackend.encrypt
        original_decrypt = FernetBackend.decrypt

        def encrypt(backend, data):
            if threading.get_ident() != foreground_id:
                observations.append(("encrypt", connections[_DB].in_atomic_block))
                worker_at_encrypt.set()
                if not writer_committed.wait(8):
                    raise AssertionError("foreground never committed while crypto blocked")
            return original_encrypt(backend, data)

        def decrypt(backend, token):
            if threading.get_ident() != foreground_id:
                observations.append(("decrypt", connections[_DB].in_atomic_block))
            return original_decrypt(backend, token)

        def worker():
            try:
                with _capture_operations(observations):
                    return migrate_row(spec, row.pk)
            finally:
                connections[_DB].close()

        with (
            patch.object(AESGCMBackend, "encrypt", encrypt),
            patch.object(FernetBackend, "decrypt", decrypt),
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            future = pool.submit(worker)
            try:
                self.assertTrue(worker_at_encrypt.wait(6), "migration did not reach provider")
                with transaction.atomic(using=_DB):
                    self.Row.objects.select_for_update(nowait=True).values_list(
                        "pk", flat=True
                    ).get(pk=row.pk)
                    row.body = "foreground wins"
                    row.save(update_fields=["body"])
                committed = _raw(self.Row, row.pk)
            finally:
                writer_committed.set()
            self.assertIs(future.result(timeout=8), RowOutcome.CONFLICT)
        self.assertEqual(
            observations,
            [("read", False), ("decrypt", False), ("encrypt", False), ("data-lock", True)],
        )
        self.assertEqual(_raw(self.Row, row.pk), committed)
        self.assertEqual(self.Row.objects.get(pk=row.pk).body, "foreground wins")

    def _migrate_while_waiting_for_real_row_lock(self, row, before_unlock):
        spec = self._spec()
        worker_connected = threading.Event()
        worker_pid = []
        stages = []

        def worker():
            connection = connections[_DB]
            try:
                with connection.cursor() as cursor:
                    cursor.execute("SELECT pg_backend_pid()")
                    worker_pid.append(cursor.fetchone()[0])
                worker_connected.set()
                with _capture_operations(stages):
                    return migrate_row(spec, row.pk)
            finally:
                connection.close()

        with ThreadPoolExecutor(max_workers=1) as pool:
            with transaction.atomic(using=_DB):
                self.Row.objects.select_for_update().values_list("pk", flat=True).get(pk=row.pk)
                future = pool.submit(worker)
                self.assertTrue(worker_connected.wait(5), "worker did not connect")
                with connections[_DB].cursor() as cursor:
                    cursor.execute("SELECT pg_backend_pid()")
                    owner_pid = cursor.fetchone()[0]
                    deadline = time.monotonic() + 4
                    while True:
                        cursor.execute("SELECT pg_blocking_pids(%s)", worker_pid)
                        if owner_pid in cursor.fetchone()[0]:
                            break
                        self.assertFalse(
                            future.done(), "worker finished before waiting for row lock"
                        )
                        self.assertLess(time.monotonic(), deadline, "worker never waited on owner")
                        threading.Event().wait(0.01)
                before_unlock()
            return future.result(timeout=8), stages

    def test_actual_lock_wait_reads_foreground_commit_not_the_prelock_snapshot(self):
        row = self._create_source(body="before the writer")

        def write_concurrently():
            row.body = "committed during the lock wait"
            row.save(update_fields=["body"])

        outcome, stages = self._migrate_while_waiting_for_real_row_lock(row, write_concurrently)
        self.assertIs(outcome, RowOutcome.CONFLICT)
        self.assertEqual(stages, [("read", False), ("data-lock", True)])
        self.assertEqual(self.Row.objects.get(pk=row.pk).body, "committed during the lock wait")

    def test_pqc_policy_change_during_actual_row_lock_wait_prevents_write(self):
        row = self._create_source(body="before the policy change")
        before = _raw(self.Row, row.pk)

        def require_strict_policy():
            conf.settings.DCF_FORCE_NIST_PQC_GUIDANCE = True

        with override_settings(DCF_FORCE_NIST_PQC_GUIDANCE=False):
            outcome, stages = self._migrate_while_waiting_for_real_row_lock(
                row, require_strict_policy
            )
        self.assertIs(outcome, RowOutcome.POLICY_CHANGED)
        self.assertEqual(stages, [("read", False), ("data-lock", True)])
        self.assertEqual(_raw(self.Row, row.pk), before)

    def test_two_prepared_migrations_commit_only_one_replacement(self):
        row = self._create_source(body="stable value")
        spec = self._spec()
        encrypt = AESGCMBackend.encrypt
        prepared = threading.Barrier(2, timeout=5)

        def prepare_both(backend, payload):
            self.assertFalse(connections[_DB].in_atomic_block)
            result = encrypt(backend, payload)
            prepared.wait()
            return result

        def worker():
            try:
                stages = []
                with _capture_operations(stages):
                    outcome = migrate_row(spec, row.pk)
                return outcome, stages
            finally:
                connections[_DB].close()

        with (
            patch.object(AESGCMBackend, "encrypt", prepare_both),
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            left = pool.submit(worker)
            right = pool.submit(worker)
            outcomes = dict(job.result(timeout=8) for job in (left, right))
        read_and_lock = [("read", False), ("data-lock", True)]
        self.assertEqual(
            outcomes,
            {
                RowOutcome.MIGRATED: [*read_and_lock, ("write", True), ("read", True)],
                RowOutcome.CONFLICT: read_and_lock,
            },
        )
        self.assertEqual(self.Row.objects.get(pk=row.pk).body, "stable value")
        self.assertIs(migrate_row(spec, row.pk), RowOutcome.ALREADY_TARGET)

    def test_postgresql_lock_failure_is_bounded_retryable_and_sanitized(self):
        row = self._create_source(body="before")
        before = _raw(self.Row, row.pk)
        spec = self._spec()

        def worker():
            connection = connections[_DB]
            try:
                with connection.cursor() as cursor:
                    cursor.execute("SET lock_timeout = '50ms'")
                try:
                    migrate_row(spec, row.pk)
                except MigrationStorageError as error:
                    self.assertTrue(error.retryable)
                    self.assertIsNone(error.__cause__)
                    self.assertIsNone(error.__context__)
                    self.assertNotIn("DCF E0 UUID Rows", str(error))
                else:
                    self.fail("worker unexpectedly acquired an owned data row")
                with connection.cursor() as cursor:
                    cursor.execute("SHOW lock_timeout")
                    self.assertEqual(cursor.fetchone()[0], "50ms")
            finally:
                connection.close()

        with ThreadPoolExecutor(max_workers=1) as pool, transaction.atomic(using=_DB):
            self.Row.objects.select_for_update().values_list("pk", flat=True).get(pk=row.pk)
            pool.submit(worker).result(timeout=4)
        self.assertEqual(_raw(self.Row, row.pk), before)

    def test_row_deleted_after_preparation_is_not_resurrected(self):
        row = self._create_source(body="delete while preparing")
        spec = self._spec()
        encrypt = AESGCMBackend.encrypt

        def delete_during_provider(backend, payload):
            self.assertFalse(connections[_DB].in_atomic_block)
            self.Row.objects.filter(pk=row.pk).delete()
            return encrypt(backend, payload)

        with patch.object(AESGCMBackend, "encrypt", delete_during_provider):
            self.assertIs(migrate_row(spec, row.pk), RowOutcome.MISSING)
        self.assertFalse(self.Row.objects.filter(pk=row.pk).exists())


class _SQLiteRefusal(unittest.TestCase):
    def test_refuses_without_database_write_or_resolution(self):
        Row, _, _ = _models()
        spec = RowMigration(Row, "body", _DB, _SOURCE, _TARGET)
        # No table is created. Config-only preflight wins over a missing
        # relation or unavailable provider for both public entry points.
        with patch("django_cryptic_fields.maintenance.row._resolve_envelope") as resolve:
            for command in (inspect_row, migrate_row):
                with self.assertRaises(ConfigurationError):
                    command(spec, uuid4())
        resolve.assert_not_called()


class MigrationRowTests(unittest.TestCase):
    def test_installed_wheel_sqlite_refusal(self):
        result = subprocess.run(
            [sys.executable, "-I", str(Path(__file__).resolve()), "sqlite"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


def load_tests(loader, _suite, _pattern):
    return loader.loadTestsFromTestCase(MigrationRowTests)


def _run(mode: str) -> int:
    with tempfile.TemporaryDirectory(prefix="dcf-row-maintenance-") as directory:
        if mode == "postgresql":
            # Never source credentials from the environment beyond the
            # explicit loopback service port of a test-owned PostgreSQL.
            port = int(os.environ["DCF_TEST_POSTGRES_PORT"])
            if not 1024 <= port <= 65535:
                raise ValueError("Invalid fixture PostgreSQL port.")
            database = {
                "ENGINE": "django.db.backends.postgresql",
                "HOST": "127.0.0.1",
                "PORT": port,
                "NAME": "dcf_fields_ci",
                "USER": "dcf_fields_ci",
                "PASSWORD": "temporary-dcf-ci-only",
                "OPTIONS": {"connect_timeout": 5},
            }
            contract = _RowContract
        elif mode == "sqlite":
            database = {
                "ENGINE": "django.db.backends.sqlite3",
                "NAME": str(Path(directory) / "refused.sqlite3"),
            }
            contract = _SQLiteRefusal
        else:
            raise ValueError("Expected postgresql or sqlite.")
        conf.settings.configure(
            DATABASES={_DB: database},
            INSTALLED_APPS=[],
            DEFAULT_AUTO_FIELD="django.db.models.AutoField",
            DCF_FIELD_ENVELOPE_RESOLVER=_resolver,
            DCF_FIELD_BLIND_INDEX_RESOLVER=_index_resolver,
        )
        django.setup()
        try:
            if mode == "postgresql":
                with connections[_DB].cursor() as cursor:
                    cursor.execute("SELECT current_database(), current_user, inet_server_port()")
                    if cursor.fetchone() != ("dcf_fields_ci", "dcf_fields_ci", 5432):
                        raise RuntimeError("Not the disposable PostgreSQL fixture.")
            result = unittest.TextTestRunner(verbosity=2).run(
                unittest.defaultTestLoader.loadTestsFromTestCase(contract)
            )
            return int(
                not result.testsRun
                or not result.wasSuccessful()
                or bool(result.skipped)
                or bool(result.expectedFailures)
            )
        finally:
            connections.close_all()


if __name__ == "__main__":
    raise SystemExit(_run(sys.argv[1]))
