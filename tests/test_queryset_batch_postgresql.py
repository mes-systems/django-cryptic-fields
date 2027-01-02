"""Installed-wheel witnesses against a disposable PostgreSQL (and optional Vault).

Run `python -I tests/test_queryset_batch_postgresql.py` for the PostgreSQL
contract, or append `vault` for the real Transit HTTP comparison. Append
`benchmark`, `benchmark-vault`, or `benchmark-vault-cross` for
timing/peak-allocation data. The cross-field benchmark also runs on the
pre-change wheel, so both versions can be measured with the same fixture.
Set DCF_TEST_BENCHMARK_ENGINE=default or batched to measure each engine in
a fresh process (isolated RSS), and DCF_TEST_BENCHMARK_ROWS/REPEATS to size it.
"""

from __future__ import annotations

import asyncio
import json
import os
import resource
import ssl
import statistics
import sys
import tempfile
import time
import tracemalloc
import unittest
from collections import Counter
from collections.abc import Generator, Sequence
from contextlib import ExitStack, closing, contextmanager
from datetime import date
from decimal import Decimal
from functools import wraps
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

import django
from asgiref.sync import sync_to_async
from django import conf, db
from django.apps import AppConfig
from django.db import IntegrityError, models
from django.db.models.functions import Upper

from django_cryptic_fields import (
    AESGCMBackend,
    BackendUnavailableError,
    BatchFailureReason,
    BatchOperationError,
    BlindIndexKeyring,
    EncryptedCharField,
    EncryptedDecimalField,
    EncryptedJSONField,
    EncryptedTextField,
    EnvelopeBackend,
    EnvelopeLimits,
    EnvelopeSuite,
    InvalidCiphertextError,
    KeyringSnapshot,
    RetryableTransportError,
    RouteIdentity,
)

_APP = "dcf_queryset_batch_contract"
_POLICY = "batch-policy"
_BODY = "sample.body"
_OLD = RouteIdentity(EnvelopeSuite.AES_256_GCM, "old", 1)
_NEW = RouteIdentity(EnvelopeSuite.AES_256_GCM, "new", 1)
_DATABASE = "dcf_fields_ci"
_BATCH = "batched"
_STOCK = "default"
_ENGINE = "django_cryptic_fields.db.backends.postgresql"
_Adapters = dict[tuple[str, str], EnvelopeBackend]
_Calls = list[tuple[str, int, int]]


def _envelope(
    policy: str,
    purpose: str,
    *,
    active: RouteIdentity = _OLD,
    limits: EnvelopeLimits | None = None,
) -> EnvelopeBackend:
    return EnvelopeBackend(
        policy_id=policy,
        purpose=purpose,
        keyring=KeyringSnapshot(active=active, routes={_OLD: "old", _NEW: "new"}),
        backends={"old": AESGCMBackend(b"k" * 32), "new": AESGCMBackend(b"K" * 32)},
        limits=EnvelopeLimits() if limits is None else limits,
    )


def _configure(directory: str, adapters: _Adapters, *, strict: bool = False) -> None:
    port = int(os.environ["DCF_TEST_POSTGRES_PORT"])
    if not 1024 <= port <= 65535:
        raise ValueError("Expected disposable PostgreSQL fixture port.")
    database = {
        "HOST": "127.0.0.1",
        "PORT": port,
        "NAME": _DATABASE,
        "USER": _DATABASE,
        "PASSWORD": "temporary-dcf-ci-only",
    }

    class ContractApp(AppConfig):
        name = _APP
        path = directory

    blind = BlindIndexKeyring(active_version=1, keys={1: b"i" * 32})
    conf.settings.configure(
        DATABASES={
            _STOCK: {
                **database,
                "ENGINE": "django.db.backends.postgresql",
                "OPTIONS": {"connect_timeout": 5},
            },
            _BATCH: {
                **database,
                "ENGINE": _ENGINE,
                "OPTIONS": {"connect_timeout": 5},
            },
        },
        INSTALLED_APPS=[ContractApp(_APP, sys.modules[__name__])],
        DEFAULT_AUTO_FIELD="django.db.models.AutoField",
        DCF_FIELD_ENVELOPE_RESOLVER=lambda policy, purpose: adapters[(policy, purpose)],
        DCF_FIELD_BLIND_INDEX_RESOLVER=lambda *_: blind,
        DCF_FORCE_NIST_PQC_GUIDANCE=strict,
    )
    django.setup()
    for alias in (_STOCK, _BATCH):
        with db.connections[alias].cursor() as cursor:
            cursor.execute("SELECT current_database(), current_user, inet_server_port()")
            if cursor.fetchone() != (_DATABASE, _DATABASE, 5432):
                raise RuntimeError("Not the disposable PostgreSQL fixture.")


@contextmanager
def _schema(*tables) -> Generator[None]:
    def drop(table):
        with db.connection.schema_editor() as editor:
            editor.delete_model(table)

    with ExitStack() as cleanup:
        for table in tables:
            with db.connection.schema_editor() as editor:
                editor.create_model(table)
            cleanup.callback(drop, table)
        yield


@contextmanager
def _observed(alias: str) -> Generator[tuple[_Calls, list[str]]]:
    """Observe the real encryption boundary and SQL shapes, never data bindings."""
    calls: _Calls = []
    statements: list[str] = []

    def sql_capture(execute, sql, params, many, context):
        statements.append(str(sql).upper())
        return execute(sql, params, many, context)

    def counting(method: str):
        original = getattr(EnvelopeBackend, method)

        @wraps(original)
        def counted(envelope, value):
            calls.append((method, id(envelope), len(value) if method.endswith("_many") else 1))
            return original(envelope, value)

        return counted

    with ExitStack() as scope:
        for method in ("encrypt", "decrypt", "encrypt_many", "decrypt_many"):
            scope.enter_context(patch.object(EnvelopeBackend, method, counting(method)))
        scope.enter_context(db.connections[alias].execute_wrapper(sql_capture))
        yield calls, statements


@contextmanager
def _native_aes(calls: _Calls) -> Generator[None]:
    """Exercise provider dispatch with real AES, not simulated cryptography."""

    def bind(operation):
        scalar = getattr(AESGCMBackend, operation)

        def many(backend, values):
            calls.append((operation, id(backend), len(values)))
            return [scalar(backend, value) for value in values]

        return many

    with (
        patch.object(AESGCMBackend, "encrypt_many", bind("encrypt"), create=True),
        patch.object(AESGCMBackend, "decrypt_many", bind("decrypt"), create=True),
    ):
        yield


def _write_sql(statements: Sequence[str]) -> list[str]:
    return [sql for sql in statements if sql.lstrip().startswith(("INSERT", "UPDATE"))]


def _raw_body(pk, *, replace: bytes | None = None) -> bytes | None:
    # SQL bypass is fixture-only: the model name and column are fixed literals.
    with db.connection.cursor() as cursor:
        if replace is not None:
            cursor.execute("UPDATE dcf_batch_record SET body=%s WHERE id=%s", [replace, pk])
        cursor.execute("SELECT body FROM dcf_batch_record WHERE id=%s", [pk])
        value = cursor.fetchone()[0]
        return None if value is None else bytes(value)


def _local_suite(adapters: _Adapters) -> unittest.TestSuite:
    class Group(models.Model):
        objects = models.Manager()
        title = EncryptedTextField(policy="separate", purpose="group.title")

        class Meta:
            app_label = _APP

    class Record(models.Model):
        objects = models.Manager()
        slug = models.CharField(max_length=32, unique=True)
        group = models.ForeignKey(
            Group, on_delete=models.CASCADE, null=True, related_name="records"
        )
        body = EncryptedTextField(
            policy=_POLICY, purpose=_BODY, null=True, blank=True, blind_index="exact"
        )
        amount = EncryptedDecimalField(
            policy=_POLICY, purpose="sample.amount", max_digits=7, decimal_places=2, null=True
        )
        label = EncryptedCharField(policy=_POLICY, purpose="sample.label", max_length=8, blank=True)

        payload = models.JSONField(default=dict)
        expires = models.DateField(null=True)
        amount_due = models.DecimalField(max_digits=7, decimal_places=2, null=True)

        class Meta:
            app_label = _APP
            db_table = "dcf_batch_record"

    class SuffixField(EncryptedTextField):
        def from_db_value(self, value, expression, connection):
            result = super().from_db_value(value, expression, connection)
            return None if result is None else result + "!"

    class Plain(models.Model):
        objects = models.Manager()
        name = models.CharField(max_length=32)
        payload = models.JSONField(default=dict)

        class Meta:
            app_label = _APP

    class Custom(models.Model):
        objects = models.Manager()
        secret = SuffixField(policy=_POLICY, purpose="custom.secret")
        payload = models.JSONField(default=dict)

        class Meta:
            app_label = _APP

    class AppHook(models.IntegerField):
        def pre_save(self, model_instance, add):
            model_instance.value["events"].append("saved")
            return super().pre_save(model_instance, add)

    class Mutable(models.Model):
        objects = models.Manager()
        value = EncryptedJSONField(policy=_POLICY, purpose="mutable.json")
        hook = AppHook(default=1)

        class Meta:
            app_label = _APP

    keys = (
        (_POLICY, "mutable.json"),
        (_POLICY, _BODY),
        (_POLICY, "sample.amount"),
        (_POLICY, "sample.label"),
        (_POLICY, "custom.secret"),
        ("separate", "group.title"),
    )

    class DatabaseFixture(unittest.TestCase):
        @classmethod
        def setUpClass(cls):
            schema = _schema(Group, Record, Plain, Custom, Mutable)
            schema.__enter__()
            cls.addClassCleanup(schema.__exit__, None, None, None)

        def setUp(self):
            adapters.update({key: _envelope(*key) for key in keys})
            Record.objects.all().delete()
            Group.objects.all().delete()
            Plain.objects.all().delete()
            Custom.objects.all().delete()
            Mutable.objects.all().delete()

    class QueryTests(DatabaseFixture):
        def setUp(self):
            super().setUp()
            self.provider_batches: _Calls = []
            scope = ExitStack()
            self.addCleanup(scope.close)
            scope.enter_context(_native_aes(self.provider_batches))

        def _rows(self):
            group = Group.objects.create(title="group payload")
            records = [
                Record(slug="a", group=group, body="😺", amount=Decimal("1.00"), label="a"),
                Record(slug="b", group=group, body="", amount=Decimal("-1.50"), label="b"),
                Record(slug="c", body=None, label="c"),
            ]
            Record.objects.bulk_create(records[:1])
            adapters[(_POLICY, _BODY)] = _envelope(_POLICY, _BODY, active=_NEW)
            Record.objects.bulk_create(records[1:])
            return records

        def test_query_paths_restore_types_and_order_with_stock_scalar_control(self):
            self._rows()
            expected = [
                ("c", None, None),
                ("b", "", Decimal("-1.50")),
                ("a", "😺", Decimal("1.00")),
            ]
            adapter = id(adapters[(_POLICY, _BODY)])
            for alias, operation in ((_BATCH, "decrypt_many"), (_STOCK, "decrypt")):
                self.provider_batches.clear()
                with self.subTest(alias=alias), _observed(alias) as (calls, _):
                    results = list(
                        Record.objects.using(alias)
                        .order_by("-slug")
                        .values_list("slug", "body", "amount")
                    )
                    self.assertEqual(results, expected)
                    self.assertIs(type(results[1][2]), Decimal)
                    self.assertEqual(
                        [(method, count) for method, owner, count in calls if owner == adapter],
                        [("decrypt_many", 2)] if alias == _BATCH else [("decrypt", 1)] * 2,
                    )
                    if alias == _STOCK:
                        self.assertTrue(all(method == operation for method, _, _ in calls))
                        self.assertEqual(self.provider_batches, [])
                    else:
                        # A native provider must see the two Decimal values
                        # together; the body values use two distinct keys.
                        self.assertTrue(
                            any(
                                op == "decrypt" and count == 2
                                for op, _, count in self.provider_batches
                            )
                        )

            query = Record.objects.using(_BATCH).order_by("-slug")
            self.assertEqual(
                [
                    (r.alias_name, r.secret)
                    for r in query.annotate(
                        alias_name=models.F("slug"), secret=models.F("body")
                    ).values_list("alias_name", "secret", named=True)
                ],
                [(slug, body) for slug, body, _ in expected],
            )

            async def iterate():
                try:
                    row = await query.aget(slug="a")
                    return row.body, [r.body async for r in query.aiterator(chunk_size=3)]
                finally:
                    await sync_to_async(db.connections.close_all, thread_sensitive=True)()

            with _observed(_BATCH) as (calls, _):
                self.assertEqual(asyncio.run(iterate()), ("😺", [None, "", "😺"]))
                self.assertEqual(
                    sum(
                        count
                        for op, owner, count in calls
                        if op == "decrypt_many" and owner == adapter
                    ),
                    2,
                )

        def test_ordinary_column_converters_do_not_break_batching(self):
            self._rows()
            row_date = date(2026, 7, 1)
            Record.objects.filter(slug="a").update(
                payload={"valid": [True, None]}, expires=row_date, amount_due=Decimal("3.10")
            )
            with _observed(_BATCH) as (calls, _):
                self.assertEqual(
                    list(
                        Record.objects.using(_BATCH)
                        .order_by("slug")
                        .values_list("body", "payload", "expires", "amount_due")
                    ),
                    [
                        ("😺", {"valid": [True, None]}, row_date, Decimal("3.10")),
                        ("", {}, None, None),
                        (None, {}, None, None),
                    ],
                )
                self.assertIn(("decrypt_many", id(adapters[(_POLICY, _BODY)]), 2), calls)

        def test_one_row_per_actual_fetch_batches_across_encrypted_columns(self):
            provider = AESGCMBackend(b"M" * 32)
            for purpose in (_BODY, "sample.amount", "sample.label"):
                adapters[(_POLICY, purpose)] = EnvelopeBackend(
                    policy_id=_POLICY,
                    purpose=purpose,
                    keyring=KeyringSnapshot(active=_OLD, routes={_OLD: "shared"}),
                    backends={"shared": provider},
                )
            query = Record.objects.using(_BATCH).order_by("slug")
            rows = [
                Record(
                    slug="first",
                    body="indexed",
                    amount=Decimal("3.10"),
                    label="alpha",
                    payload={"ordinary": True},
                ),
                Record(slug="second", body=None, label="beta", amount=Decimal("-1.50")),
            ]
            query.bulk_create(rows)
            self.assertEqual(self.provider_batches, [("encrypt", id(provider), 5)])
            self.assertTrue(all(row.pk is not None for row in rows))

            self.provider_batches.clear()
            with closing(query.iterator(chunk_size=1)) as stream:
                first = next(stream)
                self.assertEqual(
                    (first.body, first.amount, first.label, first.payload),
                    ("indexed", Decimal("3.10"), "alpha", {"ordinary": True}),
                )
                self.assertEqual(self.provider_batches, [("decrypt", id(provider), 3)])
                second = next(stream)
                self.assertEqual(
                    (second.body, second.amount, second.label),
                    (None, Decimal("-1.50"), "beta"),
                )
                self.assertEqual(
                    self.provider_batches,
                    [("decrypt", id(provider), 3), ("decrypt", id(provider), 2)],
                )

        def test_ordinary_json_is_only_decoded_as_rows_are_consumed(self):
            self._rows()
            original = models.JSONField.from_db_value
            decoded = 0

            def count_decode(field, value, expression, connection):
                nonlocal decoded
                decoded += 1
                return original(field, value, expression, connection)

            query = Record.objects.using(_BATCH).order_by("slug").values_list("body", "payload")
            with patch.object(models.JSONField, "from_db_value", count_decode):
                stream = query.iterator(chunk_size=3)
                try:
                    self.assertEqual(next(stream), ("😺", {}))
                    self.assertEqual(decoded, 1)
                    self.assertTrue(any(op == "decrypt" for op, _, _ in self.provider_batches))
                    self.assertEqual(next(stream), ("", {}))
                    self.assertEqual(decoded, 2)
                finally:
                    stream.close()

        def test_join_and_prefetch_preserve_related_rows_and_batch_ownership(self):
            self._rows()
            query = Record.objects.using(_BATCH).order_by("slug")
            with _observed(_BATCH) as (calls, _):
                self.assertEqual(
                    list(query.values_list("body", "group__title")),
                    [("😺", "group payload"), ("", "group payload"), (None, None)],
                )
                group_adapter = id(adapters[("separate", "group.title")])
                self.assertIn(("decrypt_many", group_adapter, 2), calls)
            with _observed(_BATCH) as (calls, _):
                parent = Group.objects.using(_BATCH).prefetch_related("records").get()
                self.assertEqual(sorted(r.body for r in parent.records.all()), ["", "😺"])
                self.assertIn(("decrypt_many", id(adapters[(_POLICY, _BODY)]), 2), calls)

        def test_plain_or_unsupported_conversions_are_not_replaced(self):
            Plain.objects.using(_BATCH).bulk_create(
                [
                    Plain(name="ada", payload={"alive": False}),
                    Plain(name="grace", payload=[1, None]),
                ]
            )
            Custom.objects.using(_BATCH).bulk_create(
                [Custom(secret="one", payload=[1, None]), Custom(secret="two", payload={"a": "b"})]
            )
            with _observed(_BATCH) as (calls, _):
                self.assertEqual(
                    list(
                        Plain.objects.using(_BATCH)
                        .order_by("pk")
                        .annotate(display=Upper("name"))
                        .values_list("display", "payload")
                    ),
                    [("ADA", {"alive": False}), ("GRACE", [1, None])],
                )
                self.assertEqual(calls, [])
                self.assertEqual(
                    list(
                        Custom.objects.using(_BATCH).order_by("pk").values_list("secret", "payload")
                    ),
                    [("one!", [1, None]), ("two!", {"a": "b"})],
                )
                self.assertEqual([method for method, _, _ in calls], ["decrypt", "decrypt"])

        def _tampered_query(self):
            rows = self._rows()
            value = _raw_body(rows[1].pk)
            self.assertIsNotNone(value)
            assert value is not None
            # The stored wire starts with a 44-byte authenticated blind prefix.
            changed = value[:43] + bytes([value[43] ^ 1]) + value[44:]
            _raw_body(rows[1].pk, replace=changed)
            return Record.objects.using(_BATCH).order_by("slug")

        def test_tampered_blind_prefix_fails_without_exposing_partial_query(self):
            actual = self._tampered_query()
            stream = actual.iterator(chunk_size=3)
            try:
                with _observed(_BATCH) as (calls, _), self.assertRaises(InvalidCiphertextError):
                    # The bad second row must prevent even the first row in this chunk.
                    next(stream)
            finally:
                stream.close()
            self.assertFalse(any(method == "decrypt" for method, _, _ in calls))
            self.assertEqual(actual.exclude(slug="b").get(slug="a").body, "😺")

        def test_model_iterator_does_not_read_past_requested_single_row(self):
            actual = self._tampered_query()
            owner = id(adapters[(_POLICY, _BODY)])

            def first_row(row, calls):
                self.assertEqual(row.body, "😺")
                self.assertEqual(
                    [(op, count) for op, current, count in calls if current == owner],
                    [("decrypt", 1)],
                )
                self.assertEqual(self.provider_batches, [])

            async def consume_async(calls, expect_error):
                stream = actual.aiterator(chunk_size=1)
                try:
                    first_row(await anext(stream), calls)
                    if expect_error:
                        with self.assertRaises(InvalidCiphertextError):
                            await anext(stream)
                finally:
                    await stream.aclose()
                    # Finish this fixture's nested async iterators before
                    # disconnecting their thread-sensitive PostgreSQL cursor.
                    await asyncio.get_running_loop().shutdown_asyncgens()
                    await sync_to_async(db.connections.close_all, thread_sensitive=True)()

            for expect_error in (False, True):
                with (
                    self.subTest(async_mode=False, advance=expect_error),
                    _observed(_BATCH) as (calls, _),
                ):
                    self.provider_batches.clear()
                    stream = actual.iterator(chunk_size=1)
                    try:
                        first_row(next(stream), calls)
                        if expect_error:
                            with self.assertRaises(InvalidCiphertextError):
                                next(stream)
                    finally:
                        stream.close()
                with (
                    self.subTest(async_mode=True, advance=expect_error),
                    _observed(_BATCH) as (calls, _),
                ):
                    self.provider_batches.clear()
                    asyncio.run(consume_async(calls, expect_error))

        def test_bulk_create_preserves_pk_returning_hooks_and_binary_bindings(self):
            rows = [
                Record(pk=10_000_000, slug="a", body="synthetic plaintext", label="direct"),
                Record(
                    slug="b", body="synthetic plaintext", label="second", amount=Decimal("2.00")
                ),
                Record(slug="c", body="", label="empty"),
                Record(slug="d", body=None, label="null"),
            ]
            field = cast(Any, Record)._meta.get_field("label")
            original = field.pre_save
            hook_calls = Counter()

            def label_pre_save(obj, add):
                hook_calls[obj.slug] += 1
                return original(obj, add)

            with (
                patch.object(field, "pre_save", label_pre_save),
                _observed(_BATCH) as (calls, sql),
            ):
                self.assertEqual(Record.objects.using(_BATCH).bulk_create(rows), rows)
            self.assertEqual(hook_calls, Counter({"a": 1, "b": 1, "c": 1, "d": 1}))
            self.assertEqual(rows[0].pk, 10_000_000)
            self.assertEqual(len({record.pk for record in rows}), 4)
            self.assertNotIn(None, {record.pk for record in rows})
            self.assertEqual(
                [o.body for o in rows], ["synthetic plaintext", "synthetic plaintext", "", None]
            )
            self.assertEqual([o.label for o in rows], ["direct", "second", "empty", "null"])
            self.assertTrue(any("RETURNING" in s for s in _write_sql(sql)))
            if django.VERSION >= (6, 1):
                self.assertTrue(any("UNNEST(" in s and "BYTEA[]" in s for s in _write_sql(sql)))
            self.assertIn(("encrypt_many", id(adapters[(_POLICY, _BODY)]), 2), calls)
            # Duplicate values remain separately encrypted; SQL NULL and empty remain distinct.
            a, b, empty, missing = [_raw_body(row.pk) for row in rows]
            self.assertIsNotNone(a)
            self.assertIsNotNone(b)
            self.assertNotEqual(a, b)
            self.assertIsNotNone(empty)
            self.assertIsNone(missing)
            assert a is not None and b is not None
            self.assertNotIn(b"synthetic plaintext", a + b)
            self.assertEqual(
                list(Record.objects.order_by("slug").values_list("pk", "body")),
                [(r.pk, r.body) for r in rows],
            )
            # Force real multi-row ON CONFLICT, with readback via stock Django.
            query = Record.objects.using(_BATCH)
            skipped = [Record(slug=slug, body="not kept", label="no") for slug in ("a", "c")]
            query.bulk_create(skipped, ignore_conflicts=True)
            self.assertTrue(all(item.pk is None for item in skipped))
            self.assertEqual(Record.objects.get(slug="a").body, "synthetic plaintext")

            updates = [
                Record(slug="a", body="new a", label="do not"),
                Record(slug="c", body="new c", label="do not"),
            ]
            self.provider_batches.clear()
            with _observed(_BATCH) as (_, sql):
                query.bulk_create(
                    updates, update_conflicts=True, unique_fields=["slug"], update_fields=["body"]
                )
            self.assertTrue(
                any("ON CONFLICT" in statement and "RETURNING" in statement for statement in sql)
            )
            self.assertTrue(
                any(op == "encrypt" and count == 2 for op, _, count in self.provider_batches)
            )
            self.assertEqual([item.pk for item in updates], [rows[0].pk, rows[2].pk])
            self.assertEqual(
                list(
                    Record.objects.filter(slug__in=("a", "c"))
                    .order_by("slug")
                    .values_list("body", "label")
                ),
                [("new a", "direct"), ("new c", "empty")],
            )

        def test_database_error_in_later_insert_rolls_back_first_native_batch(self):
            query = Record.objects.using(_BATCH)
            query.create(slug="taken", body="keep", label="keep")
            pending = [
                Record(slug=slug, body=slug, label="row")
                for slug in ("would insert 1", "would insert 2", "taken", "would insert 3")
            ]
            with _observed(_BATCH) as (_, sql), self.assertRaises(IntegrityError):
                query.bulk_create(pending, batch_size=2)
            self.assertEqual(len(_write_sql(sql)), 2)
            self.assertTrue(
                any(op == "encrypt" and count == 2 for op, _, count in self.provider_batches)
            )
            self.assertEqual(list(query.values_list("slug", "body")), [("taken", "keep")])

        def test_raw_case_alias_uses_stock_scalar_conversion(self):
            self._rows()
            query = Record.objects.using(_BATCH).raw(
                """
                SELECT id, CASE WHEN slug IN (%s, %s) THEN body ELSE NULL END AS body
                FROM dcf_batch_record
                ORDER BY slug
                """,
                ["a", "b"],
            )
            with _observed(_BATCH) as (calls, _):
                stream = query.iterator()
                try:
                    self.assertEqual(next(stream).body, "😺")
                    self.assertEqual(calls, [("decrypt", id(adapters[(_POLICY, _BODY)]), 1)])
                    self.assertEqual(self.provider_batches, [])
                finally:
                    stream.close()

        def test_later_application_save_hook_cannot_change_snapshotted_plaintext(self):
            rows = [Mutable(value={"events": [text]}) for text in ("one", "two")]
            with _observed(_BATCH) as (calls, _):
                Mutable.objects.using(_BATCH).bulk_create(rows)
            self.assertIn(("encrypt_many", id(adapters[(_POLICY, "mutable.json")]), 2), calls)
            self.assertEqual(
                [cast("dict[str, list[str]]", row.value)["events"] for row in rows],
                [["one", "saved"], ["two", "saved"]],
            )
            self.assertEqual(
                list(Mutable.objects.order_by("pk").values_list("value", flat=True)),
                [{"events": ["one"]}, {"events": ["two"]}],
            )

        def test_small_provider_limit_and_many_rows_stay_bounded(self):
            adapters[(_POLICY, _BODY)] = _envelope(
                _POLICY, _BODY, limits=EnvelopeLimits(max_batch_items=3)
            )
            adapter = id(adapters[(_POLICY, _BODY)])
            expected = [f"value-{index:04}" for index in range(260)]
            pending = [Record(slug=value, body=value, label="row") for value in expected]
            with _observed(_BATCH) as (calls, _):
                Record.objects.using(_BATCH).bulk_create(pending)
                self.assertEqual(
                    list(
                        Record.objects.using(_BATCH)
                        .order_by("slug")
                        .values_list("body", flat=True)
                        .iterator(chunk_size=17)
                    ),
                    expected,
                )
            for operation in ("encrypt", "decrypt"):
                actual_batches = [
                    count for op, _, count in self.provider_batches if op == operation
                ]
                self.assertGreater(sum(actual_batches), 200)
                work = [
                    (method, count)
                    for method, owner, count in calls
                    if owner == adapter and method.startswith(operation)
                ]
                self.assertEqual(sum(count for _, count in work), len(expected))
                self.assertTrue(all(count <= 3 for _, count in work))
                # Reject an implementation that merely performs a scalar loop.
                self.assertGreater(
                    sum(count for method, count in work if method.endswith("_many")), 200
                )

        def test_singleton_stream_and_scalar_valid_value_above_batch_byte_budget(self):
            key = (_POLICY, _BODY)
            adapters[key] = _envelope(*key, limits=EnvelopeLimits(max_batch_bytes=512))
            adapter = id(adapters[key])
            query = Record.objects.using(_BATCH).order_by("slug")
            large = "x" * 2048
            rows = [
                Record(slug="a", body=large, label="row"),
                Record(slug="b", body=large + "b", label="row"),
                Record(slug="c", body=large + "c", label="row"),
            ]
            with _observed(_BATCH) as (calls, _):
                query.bulk_create(rows)
                self.assertEqual(
                    list(query.values_list("body", flat=True)), [row.body for row in rows]
                )
                methods = [method for method, owner, _ in calls if owner == adapter]
                self.assertEqual(methods, ["encrypt"] * 3 + ["decrypt"] * 3)
                calls.clear()
                cursor = query.values_list("body", flat=True).iterator(chunk_size=1)
                try:
                    self.assertEqual(next(cursor), large)
                finally:
                    cursor.close()
                self.assertEqual(
                    [(op, count) for op, owner, count in calls if owner == adapter],
                    [("decrypt", 1)],
                )

        def test_invalid_later_in_same_insert_prevents_sql(self):
            query = Record.objects.using(_BATCH)
            with _observed(_BATCH) as (_, sql), self.assertRaises(ValueError):
                try:
                    query.bulk_create(
                        [
                            Record(slug="a", body="valid", label="valid"),
                            Record(slug="b", body="", label="too long!"),
                        ]
                    )
                finally:
                    self.assertEqual(_write_sql(sql), [])
                    self.assertFalse(query.exists())

        def test_fetch_modes(self):
            from django.db.models import FETCH_PEERS, FETCH_RAISE
            from django.db.models.fetch_modes import FieldFetchBlocked

            self._rows()
            query = Record.objects.using(_BATCH).only("id").order_by("slug")
            rows = list(query.fetch_mode(FETCH_PEERS))
            with _observed(_BATCH) as (calls, sql):
                self.assertEqual([row.body for row in rows], ["😺", "", None])
                self.assertEqual(sum(statement.startswith("SELECT") for statement in sql), 1)
                self.assertIn(("decrypt_many", id(adapters[(_POLICY, _BODY)]), 2), calls)
            blocked = query.fetch_mode(FETCH_RAISE).first()
            with self.assertRaises(FieldFetchBlocked):
                _ = blocked.body

    class ScalarTests(DatabaseFixture):
        def test_existing_aes_retains_scalar_calls_on_both_engines(self):
            # No test-only patch here: shipped AES has no native pair.
            for alias in (_STOCK, _BATCH):
                with self.subTest(alias=alias), _observed(alias) as (calls, _):
                    query = Record.objects.using(alias).order_by("slug")
                    query.bulk_create(
                        [
                            Record(slug=f"{alias}-a", body="first", label="first"),
                            Record(slug=f"{alias}-b", body="second", label="second"),
                        ]
                    )
                    self.assertEqual(
                        list(query.filter(slug__startswith=alias).values_list("body", flat=True)),
                        ["first", "second"],
                    )
                    owner = id(adapters[(_POLICY, _BODY)])
                    self.assertEqual(
                        [(method, count) for method, current, count in calls if current == owner],
                        [("encrypt", 1), ("encrypt", 1), ("decrypt", 1), ("decrypt", 1)],
                    )

    names = list(unittest.defaultTestLoader.getTestCaseNames(QueryTests))
    if django.VERSION < (6, 1):
        names.remove("test_fetch_modes")
    suite = unittest.TestSuite(QueryTests(name) for name in names)
    suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(ScalarTests))
    return suite


def _provider_run(*, benchmark: bool, audit: Path | None = None, mixed_witness=None) -> None:
    class Sample(models.Model):
        objects = models.Manager()
        value = EncryptedTextField(policy=_POLICY, purpose=_BODY)

        class Meta:
            app_label = _APP

    def request_count(operation: str) -> int:
        if audit is None:
            return 0
        with audit.open(encoding="utf-8") as entries:
            return sum(
                entry["type"] == "request"
                and entry["request"]["path"] == f"transit/{operation}/querybatch"
                for line in entries
                if (entry := json.loads(line))
            )

    rows = int(os.environ.get("DCF_TEST_BENCHMARK_ROWS", "256")) if benchmark else 6
    repeats = int(os.environ.get("DCF_TEST_BENCHMARK_REPEATS", "7")) if benchmark else 1
    if not (1 <= repeats <= 40 and 2 <= rows <= 1024):
        raise ValueError("Expected 1–40 repetitions with 2–1024 rows.")
    expected = [f"synthetic test value {index}" for index in range(rows)]
    case = unittest.TestCase()
    results = {}
    bench_engine = os.environ.get("DCF_TEST_BENCHMARK_ENGINE", "")
    if bench_engine not in {"", _STOCK, _BATCH}:
        raise ValueError(f"Expected {_STOCK} or {_BATCH} bench engine.")
    aliases = (bench_engine,) if benchmark and bench_engine else (_STOCK, _BATCH)
    with _schema(Sample):
        for alias in aliases:
            query = Sample.objects.using(alias).order_by("pk")

            def insert(query, pending):
                created = query.bulk_create(pending)
                case.assertTrue(all(item.pk is not None for item in created))

            def select(query):
                case.assertEqual(list(query.values_list("value", flat=True)), expected)

            run_results = []
            for _ in range(repeats):
                query.all().delete()
                pending = [Sample(value=value) for value in expected]
                start_encrypt = request_count("encrypt")
                start_decrypt = request_count("decrypt")
                start = time.perf_counter()
                insert(query, pending)
                mid = time.perf_counter()
                select(query)
                end = time.perf_counter()
                run_results.append(
                    (
                        (mid - start) * 1000,
                        (end - mid) * 1000,
                        request_count("encrypt") - start_encrypt,
                        request_count("decrypt") - start_decrypt,
                    )
                )
            peak = None
            if benchmark:
                query.all().delete()
                pending = [Sample(value=value) for value in expected]
                tracemalloc.start()
                try:
                    insert(query, pending)
                    select(query)
                    _, peak = tracemalloc.get_traced_memory()
                finally:
                    tracemalloc.stop()
            results[alias] = (run_results, peak)
        if mixed_witness is not None:
            mixed_witness(Sample, request_count)

    if audit is not None and not benchmark:
        stock = results[_STOCK][0][0]
        batched = results[_BATCH][0][0]
        case.assertEqual(stock[2:], (rows, rows))
        case.assertEqual(batched[2:], (1, 1))
        print(f"Verified real Transit requests: encrypt={rows}→1, decrypt={rows}→1.")
    if benchmark:
        for alias in aliases:
            timings, peak = results[alias]
            insert_samples, read_samples = (
                [sample[index] for sample in timings] for index in (0, 1)
            )
            insert_ms, read_ms = map(statistics.median, (insert_samples, read_samples))

            def p95(samples):
                return (
                    statistics.quantiles(samples, n=20, method="inclusive")[-1]
                    if len(samples) > 1
                    else samples[0]
                )

            data = {
                "backend": "vault" if audit else "local-aesgcm",
                "engine": alias,
                "rows": rows,
                "repeats": repeats,
                "median_insert_ms": round(insert_ms, 2),
                "median_read_ms": round(read_ms, 2),
                "p95_insert_ms": round(p95(insert_samples), 2),
                "p95_read_ms": round(p95(read_samples), 2),
                "insert_rows_per_second": round(rows * 1000 / insert_ms),
                "read_rows_per_second": round(rows * 1000 / read_ms),
                "peak_traced_bytes": peak,
                "process_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                "encrypt_requests_per_run": [timing[2] for timing in timings] if audit else None,
                "decrypt_requests_per_run": [timing[3] for timing in timings] if audit else None,
            }
            print(json.dumps(data, sort_keys=True))


def _transit_calls(audit: Path) -> list[tuple[str, int]]:
    # Inspect only public paths and batch shapes from the redacted audit log.
    # Neither a successful Python call nor a mock is proof of a Transit POST.
    calls = []
    with audit.open(encoding="utf-8") as entries:
        for line in entries:
            entry = json.loads(line)
            if entry["type"] != "request":
                continue
            request = entry["request"]
            path = request["path"]
            if path.startswith(("transit/encrypt/", "transit/decrypt/")):
                data = request["data"]
                calls.append((path, len(data["batch_input"]) if "batch_input" in data else 1))
            elif path.startswith("transit/keys/"):
                calls.append((path, 0))
    return calls


def _cross_field_vault_contract(
    adapters: _Adapters, adapter, route, shared, separate_instance, separate_key, other_route, audit
) -> None:
    class CrossRecord(models.Model):
        objects = models.Manager()
        slug = models.CharField(max_length=20, unique=True)
        secret = EncryptedTextField(policy=_POLICY, purpose="cross.secret")
        other = EncryptedTextField(policy="second-policy", purpose="cross.other")
        indexed = EncryptedTextField(policy=_POLICY, purpose="cross.indexed", blind_index="exact")
        amount = EncryptedDecimalField(
            policy=_POLICY, purpose="cross.amount", max_digits=7, decimal_places=2
        )
        details = EncryptedJSONField(policy=_POLICY, purpose="cross.details", null=True)
        ordinary = models.JSONField(default=dict)

        class Meta:
            app_label = _APP
            db_table = "dcf_cross_record"

    fields = ("secret", "other", "indexed", "amount", "details")
    bindings = {
        name: ("second-policy" if name == "other" else _POLICY, f"cross.{name}") for name in fields
    }
    adapters.update({b: adapter(route, binding=b) for b in bindings.values()})
    values = [
        ("first secret", "first other", "same index", Decimal("3.10"), {"private": [1, None]}),
        ("second secret", "second other", "same index", Decimal("-2.25"), None),
    ]
    case = unittest.TestCase()
    stock = CrossRecord.objects.using(_STOCK).order_by("slug")
    batched = CrossRecord.objects.using(_BATCH).order_by("slug")

    def objects():
        return [
            CrossRecord(
                slug=slug,
                ordinary={"ordinary": slug},
                **dict(zip(fields, row, strict=True)),
            )
            for slug, row in zip(("first", "second"), values, strict=True)
        ]

    def start():
        return len(_transit_calls(audit))

    def assert_shape(since, op, counts, key="querybatch"):
        observed = _transit_calls(audit)[since:]
        case.assertEqual(
            sorted(count for path, count in observed if path == f"transit/{op}/{key}"),
            sorted(counts),
        )
        # Strict-mode metadata is validated once per admitted operation; no
        # borrowing proof from another profile, key or prior statement.
        case.assertEqual(observed.count((f"transit/keys/{key}", 0)), len(counts))

    with _schema(CrossRecord):
        before = start()
        stock.bulk_create(objects())
        assert_shape(before, "encrypt", [1] * 9)
        before = start()
        case.assertEqual(stock.filter(slug="first").values_list(*fields).get(), values[0])
        assert_shape(before, "decrypt", [1] * 5)
        stock.all().delete()
        before = start()
        batched.bulk_create(objects()[:1])
        assert_shape(before, "encrypt", [1] * 5)
        stock.all().delete()

        before = start()
        inserted = batched.bulk_create(objects())
        assert_shape(before, "encrypt", [9])
        case.assertTrue(all(item.pk is not None for item in inserted))
        case.assertEqual(list(stock.values_list(*fields)), values)
        before = start()
        with closing(batched.values_list(*fields, "ordinary").iterator(chunk_size=1)) as rows:
            case.assertEqual(next(rows), (*values[0], {"ordinary": "first"}))
            assert_shape(before, "decrypt", [5])
            before = start()
            case.assertEqual(next(rows), (*values[1], {"ordinary": "second"}))
            assert_shape(before, "decrypt", [4])

        async def first_async_fetch():
            stream = batched.aiterator(chunk_size=1)
            try:
                before = start()
                row = await anext(stream)
                case.assertEqual(
                    (row.secret, row.other, row.indexed, row.amount, row.details), values[0]
                )
                assert_shape(before, "decrypt", [5])
            finally:
                await stream.aclose()
                await asyncio.get_running_loop().shutdown_asyncgens()
                await sync_to_async(db.connections.close_all, thread_sensitive=True)()

        asyncio.run(first_async_fetch())
        before = start()
        case.assertEqual(list(batched.values_list(*fields)), values)
        assert_shape(before, "decrypt", [9])
        # Same URL/credentials/Transit key, different backend instances:
        # the conservative proof cannot treat them as one provider.
        other_binding = bindings["other"]
        adapters[other_binding] = adapter(route, binding=other_binding, provider=separate_instance)
        before = start()
        case.assertEqual(batched.filter(slug="first").values_list(*fields).get(), values[0])
        assert_shape(before, "decrypt", [1, 4])
        adapters[other_binding] = adapter(route, binding=other_binding)

        # Tokens are valid on the same physical key, but their authenticated
        # field purposes/policies must not be interchangeable.
        def swap_columns():
            with db.connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE dcf_cross_record SET secret=other, other=secret WHERE slug=%s",
                    ["first"],
                )

        swap_columns()
        try:
            before = start()
            with case.assertRaises(InvalidCiphertextError):
                batched.filter(slug="first").values_list(*fields).get()
            assert_shape(before, "decrypt", [5])
        finally:
            swap_columns()

        original_many = type(shared).decrypt_many

        def fail_after_dispatch(backend, items):
            original_many(backend, items)
            raise BatchOperationError((), reason=BatchFailureReason.RETRYABLE_TRANSPORT)

        before = start()
        with (
            patch.object(type(shared), "decrypt_many", fail_after_dispatch),
            case.assertRaises(RetryableTransportError),
        ):
            batched.filter(slug="first").values_list(*fields).get()
        assert_shape(before, "decrypt", [5])

        def shorten_after_dispatch(backend, items):
            return original_many(backend, items)[:-1]

        before = start()
        with (
            patch.object(type(shared), "decrypt_many", shorten_after_dispatch),
            case.assertRaises(BackendUnavailableError),
        ):
            batched.filter(slug="first").values_list(*fields).get()
        assert_shape(before, "decrypt", [5])

        stock.all().delete()
        secret_binding = bindings["secret"]
        adapters[secret_binding] = adapter(_OLD, binding=secret_binding)
        adapters[other_binding] = adapter(
            other_route, binding=other_binding, provider=separate_key, current=other_route
        )
        before = start()
        batched.bulk_create(objects())
        assert_shape(before, "encrypt", [5])
        assert_shape(before, "encrypt", [2], key="queryother")
        adapters[secret_binding] = adapter(route, binding=secret_binding)
        before = start()
        case.assertEqual(list(batched.values_list(*fields)), values)
        assert_shape(before, "decrypt", [5])
        assert_shape(before, "decrypt", [2], key="queryother")
    print(
        "Verified strict Vault cross-field ORM: one-row reads 5→1, "
        "two-row writes 9→1 with NULL; native scopes, authenticated fields and no replay."
    )


def _bounded_cross_field_vault_contract(adapters, adapter, route, audit, capped_provider):
    class BudgetRecord(models.Model):
        objects = models.Manager()
        primary = EncryptedTextField(policy=_POLICY, purpose="budget.primary", null=True)
        secondary = EncryptedTextField(policy=_POLICY, purpose="budget.secondary", null=True)

        class Meta:
            app_label = _APP

    fields = ("primary", "secondary")
    primary = (_POLICY, "budget.primary")
    secondary = (_POLICY, "budget.secondary")
    case = unittest.TestCase()
    case.maxDiff = None
    query = BudgetRecord.objects.using(_BATCH).order_by("pk")
    normal_rows = [(f"primary {i}", f"secondary {i}") for i in range(8)]
    default_limits = EnvelopeLimits()
    narrow_limits = EnvelopeLimits(max_batch_bytes=256 * 1024)
    cases = (
        (
            "nullable singleton",
            [(f"primary {i}", "singleton" if i == 0 else None) for i in range(16)],
            default_limits,
            EnvelopeLimits(max_batch_items=1),
            [1, 16],
        ),
        (
            "item limit one",
            normal_rows,
            default_limits,
            EnvelopeLimits(max_batch_items=1),
            [1] * 8 + [8],
        ),
        (
            "narrow byte budget",
            normal_rows,
            default_limits,
            EnvelopeLimits(max_batch_bytes=1024),
            [1] * 8 + [8],
        ),
        (
            "scalar valid above native wire limit",
            [("x" * 200_000, f"secondary {i}") for i in range(8)],
            default_limits,
            default_limits,
            [1] * 8 + [8],
        ),
    )
    observations = []
    expected = []

    def observe(since, op):
        calls = _transit_calls(audit)[since:]
        sizes = sorted(size for path, size in calls if path == f"transit/{op}/querybatch")
        return sizes, calls.count(("transit/keys/querybatch", 0))

    def exercise(name, values, primary_limits, secondary_limits):
        query.all().delete()
        adapters[primary] = adapter(route, binding=primary, limits=primary_limits)
        adapters[secondary] = adapter(route, binding=secondary, limits=secondary_limits)
        before = len(_transit_calls(audit))
        query.bulk_create([BudgetRecord(primary=a, secondary=b) for a, b in values])
        insert = observe(before, "encrypt")
        before = len(_transit_calls(audit))
        actual = list(query.values_list(*fields).iterator(chunk_size=128))
        case.assertTrue(actual == values, f"{name}: stored values or NULLs changed")
        return insert, observe(before, "decrypt")

    def bind_capped(binding, active):
        adapters[binding] = adapter(
            active,
            binding=binding,
            provider=capped_provider,
            limits=EnvelopeLimits(max_batch_items=4),
        )

    def capped_read(name, historic_middle):
        # A local historical row or scalar-only Vault item must keep its
        # original position in the field's old grouping. Removing it and
        # repacking the remaining six Vault values can create an extra POST
        # when the actual provider supports only three elements per request.
        query.all().delete()
        values = [
            ("x" * 200_000 if i == 3 and not historic_middle else f"primary {i}", f"secondary {i}")
            for i in range(7)
        ]
        bind_capped(secondary, _OLD)
        for i, (a, b) in enumerate(values):
            bind_capped(primary, _OLD if i == 3 and historic_middle else route)
            BudgetRecord.objects.using(_STOCK).create(primary=a, secondary=b)
        bind_capped(primary, route)
        bind_capped(secondary, route)
        before = len(_transit_calls(audit))
        actual = list(query.values_list(*fields).iterator(chunk_size=128))
        case.assertTrue(actual == values, f"{name}: stored values changed")
        return observe(before, "decrypt")

    with _schema(BudgetRecord):
        for name, values, large_limits, small_limits, sizes in cases:
            insert, read = exercise(name, values, large_limits, small_limits)
            expected.append((name, (sizes, len(sizes)), (sizes, len(sizes))))
            observations.append((name, insert, read))

        mixed = exercise(
            "individually batchable mixed sizes",
            [("x" * 15_000, str(i)) for i in range(8)],
            narrow_limits,
            narrow_limits,
        )
        # A long run of NULL rows must not fragment eight compatible non-NULL
        # writes into four row-window-specific provider calls. SQL still owns
        # the complete INSERT, and reads still respect the actual fetch boundary.
        sparse_insert, sparse_read = exercise(
            "sparse rows",
            [("primary", str(i)) if i % 128 == 0 else (None, None) for i in range(385)],
            default_limits,
            default_limits,
        )
        mixed_route_cap = capped_read("historical local value among capped Vault rows", True)
        oversized_cap = capped_read("scalar-only value among capped Vault rows", False)
        # Preserve positive cross-field grouping despite a cap on native
        # items: a fallback for every configured historical-route reader
        # would make authenticated, homogeneous Vault rows scalar again.
        query.all().delete()
        bind_capped(primary, route)
        bind_capped(secondary, route)
        BudgetRecord.objects.using(_STOCK).create(primary="both current", secondary="current too")
        before = len(_transit_calls(audit))
        case.assertEqual(list(query.values_list(*fields)), [("both current", "current too")])
        homogeneous_cap = observe(before, "decrypt")
    # Compare every profile so a failure on the old wheel identifies each
    # independently throttled native group, rather than only the first.
    case.assertEqual(
        observations,
        expected,
        f"same-limit mixed shapes: {mixed}; sparse INSERT shape: {sparse_insert}",
    )
    for sizes, metadata in mixed:
        # #25 reaches eleven calls (eight large scalar-compatible items,
        # three groups of small values); a better packer may use fewer.
        case.assertLessEqual(len(sizes), 11, f"fragmented mixed-size group: {sizes}")
        case.assertEqual(sum(sizes), 16)
        case.assertEqual(metadata, len(sizes))
    case.assertLessEqual(len(sparse_insert[0]), 2, f"fragmented sparse INSERT: {sparse_insert}")
    case.assertEqual(sum(sparse_insert[0]), 8)
    case.assertEqual(sparse_insert[1], len(sparse_insert[0]))
    case.assertLessEqual(len(sparse_read[0]), 8)
    case.assertEqual(sum(sparse_read[0]), 8)
    case.assertEqual(sparse_read[1], len(sparse_read[0]))
    case.assertEqual(
        (mixed_route_cap, oversized_cap),
        (([3, 3], 2), ([1, 3, 3], 3)),
        "read regrouping increased provider calls under max_batch_items=3",
    )
    case.assertEqual(homogeneous_cap, ([2], 1))
    print(
        "Verified strict Vault batching with incompatible per-field limits: "
        "nullable singleton + sixteen values 2 POSTs, every-eight split 9 POSTs, "
        f"same-limit mixed sizes {len(mixed[0][0])}/{len(mixed[1][0])} write/read POSTs; "
        f"sparse INSERT {len(sparse_insert[0])} POSTs; capped mixed-route/oversized reads 2/3 POSTs."
    )


def _cross_field_vault_benchmark(adapters: _Adapters, make_adapter, route, audit: Path) -> None:
    class Meta:
        app_label = _APP

    fields = tuple(f"value_{position}" for position in range(10))
    declarations = {
        "__module__": __name__,
        "Meta": Meta,
        **{
            name: EncryptedTextField(policy=_POLICY, purpose=f"benchmark.{name}", null=True)
            for name in fields
        },
    }
    Sample = cast(Any, type("CrossBenchmark", (models.Model,), declarations))
    adapters.update(
        {
            (_POLICY, f"benchmark.{name}"): make_adapter(
                route, binding=(_POLICY, f"benchmark.{name}")
            )
            for name in fields
        }
    )
    repeats = int(os.environ.get("DCF_TEST_BENCHMARK_REPEATS", "7"))
    alias = os.environ.get("DCF_TEST_BENCHMARK_ENGINE", _BATCH)
    if not 1 <= repeats <= 40 or alias not in {_STOCK, _BATCH}:
        raise ValueError("Expected 1–40 repetitions and a disposable benchmark engine.")
    case = unittest.TestCase()
    query = Sample.objects.using(alias).order_by("pk")
    with _schema(Sample):
        for rows, width in ((1, 2), (1, 5), (1, 10), (16, 5)):
            projection = fields[:width]
            expected = [
                tuple(f"synthetic {row} {column}" for column in range(width)) for row in range(rows)
            ]

            def operation(projection, expected):
                query.all().delete()
                pending = [Sample(**dict(zip(projection, row, strict=True))) for row in expected]
                before = len(_transit_calls(audit))
                start = time.perf_counter()
                query.bulk_create(pending)
                mid = time.perf_counter()
                actual = list(query.values_list(*projection))
                end = time.perf_counter()
                case.assertEqual(actual, expected)
                requests = _transit_calls(audit)[before:]
                return (
                    (mid - start) * 1000,
                    (end - mid) * 1000,
                    requests.count(("transit/keys/querybatch", 0)),
                    sum(path == "transit/encrypt/querybatch" for path, _ in requests),
                    sum(path == "transit/decrypt/querybatch" for path, _ in requests),
                )

            operation(projection, expected)  # Discard one warm-up per shape.
            runs = [operation(projection, expected) for _ in range(repeats)]
            tracemalloc.start()
            try:
                # Exclude audit parsing from allocation and life-cycle timings.
                pending = [Sample(**dict(zip(projection, row, strict=True))) for row in expected]
                query.all().delete()
                query.bulk_create(pending)
                case.assertEqual(list(query.values_list(*projection)), expected)
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()

            def describe(samples):
                p95 = (
                    statistics.quantiles(samples, n=20, method="inclusive")[-1]
                    if len(samples) > 1
                    else samples[0]
                )
                return {
                    "p50_ms": round(statistics.median(samples), 3),
                    "p95_ms": round(p95, 3),
                }

            print(
                json.dumps(
                    {
                        "backend": "vault-cross-field",
                        "engine": alias,
                        "rows": rows,
                        "columns": width,
                        "repeats": repeats,
                        "insert": describe([run[0] for run in runs]),
                        "read": describe([run[1] for run in runs]),
                        "metadata_requests": [run[2] for run in runs],
                        "encrypt_requests": [run[3] for run in runs],
                        "decrypt_requests": [run[4] for run in runs],
                        "peak_traced_bytes": peak,
                        "process_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    },
                    sort_keys=True,
                )
            )


def _with_vault(directory: str, adapters: _Adapters, *, mode: str) -> None:
    # Only the existing fixture path is appended; -I still uses the installed DCF wheel.
    sys.path.append(str(Path(__file__).resolve().parent))
    from test_vault_pqc_live import _server

    from django_cryptic_fields.vault import VaultProfile, VaultTransitBackend, close_vault_clients

    _configure(directory, adapters, strict=True)
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        raise RuntimeError("Strict Vault witness requires OpenSSL 3.5+.")
    binary = Path(os.environ["DCF_TEST_VAULT_BINARY"]).resolve(strict=True)
    work = Path(directory)
    with _server(binary, work) as (origin, setup):
        setup("sys/mounts/transit", type="transit")
        for name in ("querybatch", "queryother"):
            setup(f"transit/keys/{name}", type="aes256-gcm96")
        policy = "\n".join(
            f'path "transit/{path}/{name}" {{ capabilities=["{capability}"] }}'
            for name in ("querybatch", "queryother")
            for path, capability in (("encrypt", "update"), ("decrypt", "update"), ("keys", "read"))
        )
        setup("sys/policies/acl/querybatch", policy=policy)
        token = setup("auth/token/create", policies=["querybatch"], no_default_policy=True).json()[
            "auth"
        ]["client_token"]
        audit = work / "audit.jsonl"
        setup("sys/audit/local", type="file", options={"file_path": str(audit)})
        route = RouteIdentity(EnvelopeSuite.VAULT_TRANSIT, "querybatch", 1)
        profile = VaultProfile(address=origin, token=token, ca_bundle=str(work / "ca.pem"))
        backend = VaultTransitBackend(profile, key="querybatch")
        key = (_POLICY, _BODY)
        local = AESGCMBackend(b"k" * 32)

        def adapter(active, *, binding=key, provider=backend, current=route, limits=None):
            return EnvelopeBackend(
                policy_id=binding[0],
                purpose=binding[1],
                keyring=KeyringSnapshot(active=active, routes={_OLD: "local", current: "vault"}),
                backends={"local": local, "vault": provider},
                limits=EnvelopeLimits() if limits is None else limits,
            )

        def mixed_witness(model, count):
            case = unittest.TestCase()
            query = model.objects.using(_BATCH).order_by("pk")
            query.all().delete()
            adapters[key] = adapter(_OLD)
            local_encrypts = count("encrypt")
            query.bulk_create([model(value="old first"), model(value="old second")])
            case.assertEqual(count("encrypt"), local_encrypts)
            adapters[key] = adapter(route)
            query.bulk_create([model(value="new first"), model(value="new second")])
            start = count("decrypt")
            case.assertEqual(
                list(query.values_list("value", flat=True)),
                ["old first", "old second", "new first", "new second"],
            )
            case.assertEqual(count("decrypt") - start, 1)
            print("Verified historic local AES and active Vault records in one batched ORM read.")

        adapters[key] = adapter(route)
        try:
            if mode == "benchmark-vault-cross":
                _cross_field_vault_benchmark(adapters, adapter, route, audit)
                return
            benchmark = mode == "benchmark-vault"
            _provider_run(
                benchmark=benchmark,
                audit=audit,
                mixed_witness=None if benchmark else mixed_witness,
            )
            if not benchmark:
                _cross_field_vault_contract(
                    adapters,
                    adapter,
                    route,
                    backend,
                    VaultTransitBackend(profile, key="querybatch"),
                    VaultTransitBackend(profile, key="queryother"),
                    RouteIdentity(EnvelopeSuite.VAULT_TRANSIT, "queryother", 1),
                    audit,
                )
                _bounded_cross_field_vault_contract(
                    adapters,
                    adapter,
                    route,
                    audit,
                    VaultTransitBackend(profile, key="querybatch", max_batch_items=3),
                )
        finally:
            close_vault_clients()


def load_tests(_loader, _standard_tests, _pattern):
    # This fixture requires the dedicated disposable PostgreSQL job.
    return unittest.TestSuite()


def _run(mode: str = "postgresql") -> int:
    adapters: _Adapters = {}
    with tempfile.TemporaryDirectory(prefix="dcf-query-batch-") as directory:
        try:
            if mode in {"vault", "benchmark-vault", "benchmark-vault-cross"}:
                _with_vault(directory, adapters, mode=mode)
            elif mode in {"postgresql", "benchmark"}:
                _configure(directory, adapters)
                if mode == "benchmark":
                    adapters[(_POLICY, _BODY)] = _envelope(_POLICY, _BODY)
                    _provider_run(benchmark=True)
                else:
                    result = unittest.TextTestRunner(verbosity=2).run(_local_suite(adapters))
                    return int(
                        not result.testsRun
                        or not result.wasSuccessful()
                        or bool(result.skipped)
                        or bool(result.expectedFailures)
                    )
            else:
                raise ValueError("Expected postgresql, vault, or a supported benchmark mode.")
        finally:
            if conf.settings.configured:
                db.connections.close_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(_run(*sys.argv[1:]))
