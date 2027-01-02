"""Installed wheel contract for literal-only encrypted bulk updates."""

from __future__ import annotations

import asyncio
import json
import os
import ssl
import sys
import tempfile
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from unittest.mock import patch

from asgiref.sync import sync_to_async
from django import conf, db
from django.db import IntegrityError, models, router, transaction
from django.db.models.expressions import RawSQL
from django.db.models.functions import Upper

from django_cryptic_fields import (
    AESGCMBackend,
    BatchFailureReason,
    BatchOperationError,
    ConfigurationError,
    EncryptedBinaryField,
    EncryptedTextField,
    EnvelopeBackend,
    EnvelopeLimits,
    EnvelopeSuite,
    KeyringSnapshot,
    RetryableTransportError,
    RouteIdentity,
    abulk_update_encrypted,
    bulk_update_encrypted,
)
from django_cryptic_fields import bulk_update as bulk_module

_POLICY = "bulk-update-fixture"
_PURPOSES = ("first", "second", "binary")
_ROUTE = RouteIdentity(EnvelopeSuite.AES_256_GCM, "fixture", 1)


def _bindings(adapters, provider, route=_ROUTE, *, limits=None):
    limits = {} if limits is None else limits
    for purpose in _PURPOSES:
        adapters[(_POLICY, purpose)] = EnvelopeBackend(
            policy_id=_POLICY,
            purpose=purpose,
            keyring=KeyringSnapshot(active=route, routes={route: "fixture"}),
            backends={"fixture": provider},
            limits=limits.get(purpose, EnvelopeLimits()),
        )


def _row_model(app):
    class Row(models.Model):
        body = EncryptedTextField(
            policy=_POLICY,
            purpose="first",
            db_column="body-storage",
            null=True,
            blind_index="exact",
        )
        note = EncryptedTextField(policy=_POLICY, purpose="second")
        binary = EncryptedBinaryField(policy=_POLICY, purpose="binary", null=True)
        priority = models.PositiveIntegerField(default=1)
        metadata = models.JSONField(default=dict)
        selected = models.BooleanField(default=True)
        occurred_at = models.DateTimeField(default=datetime(2026, 1, 1, tzinfo=timezone.utc))

        class Meta:
            app_label = app

    return Row


@contextmanager
def _native_aes(calls, *, failure=None):
    original_encrypt = AESGCMBackend.encrypt

    def single(self, value):
        calls.append(("scalar", 1))
        if failure is not None:
            raise AssertionError("A failed batch must not replay as scalar.")
        return original_encrypt(self, value)

    def many(self, values):
        calls.append(("batch", len(values)))
        if failure is not None:
            raise failure
        return [original_encrypt(self, value) for value in values]

    with (
        patch.object(AESGCMBackend, "encrypt", single),
        patch.object(AESGCMBackend, "encrypt_many", many, create=True),
        patch.object(
            AESGCMBackend,
            "decrypt_many",
            lambda self, values: [self.decrypt(x) for x in values],
            create=True,
        ),
    ):
        yield


def _postgresql(app, schema, stock, batched, adapters):
    Row = _row_model(app)
    provider = AESGCMBackend(bytes(32))

    class Contract(unittest.TestCase):
        def setUp(self):
            scope = schema(Row)
            scope.__enter__()
            self.addCleanup(scope.__exit__, None, None, None)
            _bindings(adapters, provider)
            self.stock = Row.objects.using(stock)
            self.qs = Row.objects.using(batched)
            self.one = self.stock.create(body="old", note="first previous")
            self.two = self.stock.create(body="other", note="second previous", selected=False)

        def test_cross_field_batch_preserves_scope_type_and_storage(self):
            payload = b"vault:v799:token-shaped-plaintext"
            first = Row(
                pk=self.one.pk,
                body="literal secret",
                note="other secret",
                binary=payload,
                priority=7,
                metadata={"nested": ["original"]},
            )
            second = Row(
                pk=self.two.pk,
                body="not in scope",
                note="scope",
                binary=b"secret",
                priority=8,
                metadata={"nested": ["excluded"]},
            )
            statements = []
            calls = []
            mutations = []

            def capture(execute, sql, params, many, context):
                if sql.startswith("UPDATE"):
                    statements.append(sql)
                    self.assertTrue(
                        all(
                            marker not in repr(params)
                            for marker in (
                                "literal secret",
                                "other secret",
                                "token-shaped-plaintext",
                                "not in scope",
                            )
                        )
                    )
                return execute(sql, params, many, context)

            original = AESGCMBackend.encrypt

            def mutate_during_encrypt(backend, values):
                calls.append(len(values))
                first.metadata["nested"][0] = "mutated"
                mutations.append(True)
                return [original(backend, value) for value in values]

            with (
                db.connections[batched].execute_wrapper(capture),
                patch.object(AESGCMBackend, "encrypt_many", mutate_during_encrypt, create=True),
                patch.object(
                    AESGCMBackend,
                    "decrypt_many",
                    lambda self, values: [self.decrypt(v) for v in values],
                    create=True,
                ),
            ):
                self.assertEqual(
                    bulk_update_encrypted(
                        self.qs.filter(selected=True),
                        [first, second],
                        ["body", "note", "binary", "priority", "metadata"],
                    ),
                    1,
                )
            self.assertEqual(calls, [6])
            self.assertEqual(mutations, [True])
            self.assertEqual(len(statements), 1)
            self.assertIn('"body-storage"', statements[0])
            self.assertIn('"selected"', statements[0])
            self.assertEqual(first.body, "literal secret")
            self.assertEqual(first.binary, payload)
            result = self.stock.get(pk=self.one.pk)
            self.assertEqual(
                (result.body, result.note, result.binary, result.priority, result.metadata),
                ("literal secret", "other secret", payload, 7, {"nested": ["original"]}),
            )
            self.assertEqual(self.stock.get(pk=self.two.pk).body, "other")
            with db.connections[stock].cursor() as cur:
                table = db.connections[stock].ops.quote_name(Row._meta.db_table)
                cur.execute(f'SELECT "binary" FROM {table} WHERE id = %s', [self.one.pk])
                self.assertNotEqual(bytes(cur.fetchone()[0]), payload)

        def test_custom_timezone_is_refused_before_any_crypto_or_sql(self):
            class MutableTimezone(tzinfo):
                offset = timedelta(0)

                def utcoffset(self, dt):
                    return self.offset

                def dst(self, dt):
                    return timedelta(0)

                def tzname(self, dt):
                    return "custom"

            zone = MutableTimezone()
            row = Row(
                pk=self.one.pk,
                body="new",
                note="changed too",
                occurred_at=datetime(2026, 1, 2, 12, tzinfo=zone),
            )
            original = AESGCMBackend.encrypt
            calls = []

            def change_zone(provider, values):
                calls.append(len(values))
                zone.offset = timedelta(hours=3)
                return [original(provider, value) for value in values]

            statements = []

            def capture(execute, sql, params, many, context):
                statements.append(sql)
                return execute(sql, params, many, context)

            with (
                db.connections[batched].execute_wrapper(capture),
                patch.object(AESGCMBackend, "encrypt_many", change_zone, create=True),
                patch.object(AESGCMBackend, "encrypt", side_effect=AssertionError("no I/O")),
                patch.object(
                    AESGCMBackend, "decrypt_many", lambda self, values: values, create=True
                ),
                self.assertRaises(TypeError),
            ):
                bulk_update_encrypted(self.qs, [row], ["body", "note", "occurred_at"])
            self.assertEqual(calls, [])
            self.assertEqual(statements, [])
            self.assertEqual(self.stock.get(pk=self.one.pk).body, "old")
            self.assertEqual(
                self.stock.get(pk=self.one.pk).occurred_at,
                datetime(2026, 1, 1, tzinfo=timezone.utc),
            )
            row.occurred_at = datetime(2026, 1, 2, 12, tzinfo=timezone(timedelta(hours=3)))
            with _native_aes(calls):
                self.assertEqual(
                    bulk_update_encrypted(self.qs, [row], ["body", "note", "occurred_at"]), 1
                )
            self.assertEqual(calls, [("batch", 2)])
            self.assertEqual(
                self.stock.get(pk=self.one.pk).occurred_at,
                datetime(2026, 1, 2, 9, tzinfo=timezone.utc),
            )

        def test_duplicate_pk_sql_batch_wins_not_crypto_window(self):
            size = 129
            inputs = [Row(pk=self.one.pk, body=f"input-{i}") for i in range(size)]
            calls = []
            with _native_aes(calls):
                self.assertEqual(bulk_update_encrypted(self.qs, inputs, ["body"]), 1)
            self.assertEqual(calls, [("batch", 128), ("scalar", 1)])
            self.assertEqual(self.stock.get(pk=self.one.pk).body, "input-0")
            self.assertEqual(bulk_update_encrypted(self.qs, inputs, ["body"], batch_size=128), 2)
            self.assertEqual(self.stock.get(pk=self.one.pk).body, "input-128")

        def test_single_value_budget_and_distinct_bulk_limits_do_not_disable_adjacent_batch(self):
            for binary_budget in (512, 16):
                with self.subTest(binary_budget=binary_budget):
                    common = EnvelopeLimits(max_batch_bytes=512)
                    _bindings(
                        adapters,
                        provider,
                        limits={
                            "first": common,
                            "second": common,
                            "binary": EnvelopeLimits(max_batch_bytes=binary_budget),
                        },
                    )
                    calls = []
                    row = Row(
                        pk=self.one.pk, body="normal", note="still normal", binary=b"a" * 1024
                    )
                    with _native_aes(calls):
                        self.assertEqual(
                            bulk_update_encrypted(self.qs, [row], ["body", "binary", "note"]), 1
                        )
                    self.assertCountEqual(calls, [("scalar", 1), ("batch", 2)])
                    self.assertEqual(self.stock.get(pk=self.one.pk).binary, b"a" * 1024)

        def test_rejects_late_bad_input_before_provider_or_sql(self):
            valid = Row(pk=self.one.pk, body="valid", note="valid")
            rejected = (
                (Row(pk=self.two.pk, body=models.F("body"), note="plain"), ["body", "note"]),
                (Row(pk=self.two.pk, body="plain", note=None), ["body", "note"]),
                (
                    Row(pk=self.two.pk, body="plain", note="plain", priority="bad"),
                    ["body", "note", "priority"],
                ),
                (self.stock.only("pk").get(pk=self.two.pk), ["body", "note"]),
                (Row(pk=None, body="plain", note="plain"), ["body", "note"]),
                (Row(pk=self.two.pk, body=models.Value("plain"), note="plain"), ["body", "note"]),
            )
            for bad, fields in rejected:
                with (
                    self.subTest(fields=fields),
                    patch.object(AESGCMBackend, "encrypt", side_effect=AssertionError("no I/O")),
                    patch.object(
                        AESGCMBackend,
                        "encrypt_many",
                        side_effect=AssertionError("no I/O"),
                        create=True,
                    ),
                    self.assertRaises((ValueError, TypeError)),
                ):
                    bulk_update_encrypted(self.qs, [valid, bad], fields)
            self.assertEqual(self.stock.get(pk=self.one.pk).body, "old")

        def test_late_conversion_failure_does_not_retain_input_or_dispatch(self):
            valid = Row(pk=self.one.pk, body="new")
            marker = "secret raw conversion input"
            for broken, fields in (
                (Row(pk=marker, body="secret"), ["body"]),
                (Row(pk=self.two.pk, body="secret", priority=marker), ["body", "priority"]),
            ):

                def no_sql(*_args):
                    raise AssertionError("invalid input dispatched SQL")

                with (
                    self.subTest(fields=fields),
                    db.connections[batched].execute_wrapper(no_sql),
                    patch.object(AESGCMBackend, "encrypt", side_effect=AssertionError("no I/O")),
                    self.assertRaises(ValueError) as caught,
                ):
                    bulk_update_encrypted(self.qs, [valid, broken], fields)
                self.assertNotIn(marker, str(caught.exception))
                self.assertIsNone(caught.exception.__context__)
                self.assertIsNone(caught.exception.__cause__)
            self.assertEqual(self.stock.get(pk=self.one.pk).body, "old")

        def test_normal_orm_guard_and_unsafe_scope_do_not_gain_authority(self):
            row = Row(pk=self.one.pk, body="plain")
            expression = models.Case(models.When(pk=self.one.pk, then=models.Value("plain")))
            for write in (
                lambda: self.qs.update(body="plain"),
                lambda: self.qs.update(body=expression),
                lambda: self.qs.update(binary=b"pre-encrypted"),
                lambda: self.qs.bulk_update([row], ["body"]),
            ):
                with self.assertRaises(TypeError):
                    write()
            for query in (
                self.qs[:1],
                self.qs.values("pk"),
                self.qs.distinct(),
                self.qs.annotate(test=Upper("metadata")),
                self.qs.select_for_update(),
                self.qs.extra(where=["true"]),
                self.qs.filter(RawSQL("true", [], output_field=models.BooleanField())),
                self.qs.order_by(RawSQL("id", [])),
                self.qs.filter(pk__in=self.qs.values("pk")),
                self.qs.union(self.qs),
            ):
                with self.assertRaises(ValueError):
                    bulk_update_encrypted(query, [row], ["body"])
            with self.assertRaises(ConfigurationError):
                bulk_update_encrypted(self.stock, [row], ["body"])
            self.assertEqual(self.stock.get(pk=self.one.pk).body, "old")

        def test_filtered_join_refuses_raw_on_without_breaking_ordinary_join(self):
            class Child(models.Model):
                target = models.ForeignKey(Row, related_name="children", on_delete=models.CASCADE)
                state = models.IntegerField()
                objects = models.Manager()

                class Meta:
                    app_label = app

            row = Row(pk=self.one.pk, body="new")
            with schema(Child):
                Child.objects.using(stock).create(target=self.one, state=17)
                filtered = self.qs.alias(
                    allowed=models.FilteredRelation(
                        "children", condition=models.Q(children__state=RawSQL("17", []))
                    )
                ).filter(allowed__isnull=False)

                def no_sql(*_args):
                    raise AssertionError("refused predicate dispatched SQL")

                with (
                    db.connections[batched].execute_wrapper(no_sql),
                    patch.object(AESGCMBackend, "encrypt", side_effect=AssertionError("no I/O")),
                    self.assertRaises(ValueError),
                ):
                    bulk_update_encrypted(filtered, [row], ["body"])
                self.assertEqual(self.stock.get(pk=self.one.pk).body, "old")
                ordinary = self.qs.filter(children__state=17)
                self.assertEqual(bulk_update_encrypted(ordinary, [row], ["body"]), 1)
                self.assertEqual(self.stock.get(pk=self.one.pk).body, "new")

        def test_routes_only_write_and_preserves_user_pinned_alias(self):
            row = Row(pk=self.one.pk, body="new")
            query = Row.objects.filter(pk=self.one.pk)
            with (
                patch.object(router, "db_for_read", side_effect=AssertionError("read route")),
                patch.object(router, "db_for_write", return_value=batched) as resolve,
            ):
                self.assertEqual(bulk_update_encrypted(query, [row], ["body"]), 1)
                resolve.assert_called_once()
                with self.assertRaises(ConfigurationError):
                    bulk_update_encrypted(query.using(stock), [row], ["body"])
                resolve.assert_called_once()
            self.assertIsNone(query._db)
            self.assertEqual(self.stock.get(pk=self.one.pk).body, "new")

        def test_database_failure_rolls_back_first_statement_and_row_state(self):
            first = Row(pk=self.one.pk, body="first", priority=7)
            marker = "ordinary confidential value from failed row"
            second = Row(pk=self.two.pk, body="second", priority=-1, metadata={"value": marker})
            with self.assertRaises(IntegrityError) as caught:
                bulk_update_encrypted(
                    self.qs, [first, second], ["body", "priority", "metadata"], batch_size=1
                )
            self.assertNotIn(marker, repr(caught.exception))
            self.assertIsNone(caught.exception.__context__)
            self.assertIsNone(caught.exception.__cause__)
            self.assertEqual(self.stock.get(pk=self.one.pk).body, "old")
            self.assertEqual(self.stock.get(pk=self.two.pk).body, "other")
            self.assertEqual(first.body, "first")

        def test_authorized_json_predicate_is_frozen_before_router_and_provider(self):
            self.stock.filter(pk=self.one.pk).update(metadata={"tenant": "allow"})
            self.stock.filter(pk=self.two.pk).update(metadata={"tenant": "deny"})
            original = AESGCMBackend.encrypt
            for mutate_in in ("router", "provider"):
                with self.subTest(mutate_in=mutate_in):
                    self.stock.filter(pk=self.one.pk).update(body=None)
                    predicate = {"tenant": "allow"}
                    authorized = Row.objects.filter(metadata__contains=predicate)
                    candidates = [
                        Row(pk=self.one.pk, body="allowed new", note="allowed note"),
                        Row(pk=self.two.pk, body="must not persist", note="must not persist"),
                    ]

                    def choose_alias(*_args, mutate_in=mutate_in, predicate=predicate, **_kwargs):
                        if mutate_in == "router":
                            predicate["tenant"] = "deny"
                        return batched

                    def encrypt(backend, values, mutate_in=mutate_in, predicate=predicate):
                        if mutate_in == "provider":
                            predicate["tenant"] = "deny"
                        return [original(backend, value) for value in values]

                    with (
                        patch.object(router, "db_for_write", side_effect=choose_alias),
                        patch.object(AESGCMBackend, "encrypt_many", encrypt, create=True),
                        patch.object(
                            AESGCMBackend,
                            "decrypt_many",
                            lambda self, values: [self.decrypt(v) for v in values],
                            create=True,
                        ),
                    ):
                        self.assertEqual(
                            bulk_update_encrypted(authorized, candidates, ["body", "note"]), 1
                        )
                    self.assertEqual(predicate["tenant"], "deny")
                    self.assertEqual(self.stock.get(pk=self.one.pk).body, "allowed new")
                    self.assertEqual(self.stock.get(pk=self.two.pk).body, "other")

        def test_sparse_null_cells_share_native_group_despite_row_distance(self):
            inputs = [
                Row(
                    pk=self.one.pk,
                    body="present" if i % 128 == 0 else None,
                    binary=b"present" if i % 128 == 0 else None,
                )
                for i in range(385)
            ]
            calls = []
            with _native_aes(calls):
                self.assertEqual(bulk_update_encrypted(self.qs, inputs, ["body", "binary"]), 1)
            self.assertEqual(calls, [("batch", 8)])
            self.assertEqual(self.stock.get(pk=self.one.pk).body, "present")

        def test_provider_failure_never_persists_or_replays(self):
            first = Row(pk=self.one.pk, body="first", note="new note")
            failure = BatchOperationError((1,), reason=BatchFailureReason.RETRYABLE_TRANSPORT)
            calls = []
            with _native_aes(calls, failure=failure), self.assertRaises(RetryableTransportError):
                bulk_update_encrypted(self.qs, [first], ["body", "note"])
            self.assertEqual(calls, [("batch", 2)])
            self.assertEqual(self.stock.get(pk=self.one.pk).body, "old")

        def test_debug_and_configuration_drift_refuse_before_sql(self):
            target = Row(pk=self.one.pk, body="new", note="new note")
            connection = db.connections[batched]
            with (
                patch.object(connection, "force_debug_cursor", True),
                patch.object(AESGCMBackend, "encrypt", side_effect=AssertionError("no I/O")),
                self.assertRaises(ConfigurationError),
            ):
                bulk_update_encrypted(self.qs, [target], ["body", "note"])
            original = AESGCMBackend.encrypt
            for setting, replacement in (
                ("DCF_FORCE_NIST_PQC_GUIDANCE", True),
                ("DCF_FIELD_ENVELOPE_RESOLVER", lambda *args: adapters[args]),
                ("DCF_FIELD_BLIND_INDEX_RESOLVER", lambda *args: None),
            ):

                def change_policy(backend, values, setting=setting, replacement=replacement):
                    result = [original(backend, value) for value in values]
                    setattr(conf.settings, setting, replacement)
                    return result

                with (
                    self.subTest(setting=setting),
                    patch.object(conf.settings, setting, getattr(conf.settings, setting)),
                    patch.object(AESGCMBackend, "encrypt_many", change_policy, create=True),
                    patch.object(
                        AESGCMBackend,
                        "decrypt_many",
                        lambda self, values: [self.decrypt(v) for v in values],
                        create=True,
                    ),
                    self.assertRaises(ConfigurationError),
                ):
                    bulk_update_encrypted(self.qs, [target], ["body", "note"])
            self.assertEqual(self.stock.get(pk=self.one.pk).body, "old")

        def test_resolver_change_does_not_dispatch_second_native_window(self):
            objects = [Row(pk=self.one.pk, body="new") for _ in range(129)]
            original = AESGCMBackend.encrypt
            dispatched = []

            def revoke(backend, values):
                dispatched.append(len(values))
                sealed = [original(backend, value) for value in values]
                conf.settings.DCF_FIELD_ENVELOPE_RESOLVER = lambda *_: None
                return sealed

            with (
                patch.object(
                    conf.settings,
                    "DCF_FIELD_ENVELOPE_RESOLVER",
                    conf.settings.DCF_FIELD_ENVELOPE_RESOLVER,
                ),
                patch.object(AESGCMBackend, "encrypt_many", revoke, create=True),
                patch.object(
                    AESGCMBackend,
                    "decrypt_many",
                    lambda self, values: [self.decrypt(v) for v in values],
                    create=True,
                ),
                patch.object(
                    AESGCMBackend,
                    "encrypt",
                    side_effect=AssertionError("unexpected second dispatch"),
                ),
                self.assertRaises(ConfigurationError),
            ):
                bulk_update_encrypted(self.qs, objects, ["body"])
            self.assertEqual(dispatched, [128])
            self.assertEqual(self.stock.get(pk=self.one.pk).body, "old")

        def test_resolver_change_does_not_dispatch_to_next_provider_in_window(self):
            note_key = (_POLICY, "second")
            old = adapters[note_key]
            other = AESGCMBackend(b"A" * 32)
            adapters[note_key] = EnvelopeBackend(
                policy_id=_POLICY,
                purpose="second",
                keyring=old._keyring,
                backends={"fixture": other},
            )
            original = AESGCMBackend.encrypt
            dispatched = []

            def revoke(backend, value):
                dispatched.append(backend)
                sealed = original(backend, value)
                conf.settings.DCF_FIELD_ENVELOPE_RESOLVER = lambda *_: None
                return sealed

            with (
                patch.object(
                    conf.settings,
                    "DCF_FIELD_ENVELOPE_RESOLVER",
                    conf.settings.DCF_FIELD_ENVELOPE_RESOLVER,
                ),
                patch.object(AESGCMBackend, "encrypt", revoke),
                patch.object(
                    AESGCMBackend,
                    "encrypt_many",
                    side_effect=AssertionError("singletons stay scalar"),
                    create=True,
                ),
                patch.object(
                    AESGCMBackend,
                    "decrypt_many",
                    lambda self, values: [self.decrypt(v) for v in values],
                    create=True,
                ),
                self.assertRaises(ConfigurationError),
            ):
                bulk_update_encrypted(
                    self.qs, [Row(pk=self.one.pk, body="new", note="new")], ["body", "note"]
                )
            self.assertEqual(dispatched, [provider])
            adapters[note_key] = old
            self.assertEqual(self.stock.get(pk=self.one.pk).body, "old")

        def test_server_side_binding_parameter_preflight_preserves_explicit_batch_size(self):
            connection = db.connections[batched]
            options = connection.settings_dict["OPTIONS"]
            scope = self.qs.filter(priority__gte=1)
            oversized = [
                Row(pk=self.one.pk + index, body="new", note="new too") for index in range(13_200)
            ]
            duplicates = [
                Row(pk=self.one.pk, body="earlier", note="earlier"),
                Row(pk=self.one.pk, body="later", note="later"),
            ]
            parameters = []
            calls = []

            def capture(execute, sql, params, many, context):
                if sql.startswith("UPDATE"):
                    parameters.append(len(params))
                return execute(sql, params, many, context)

            def no_sql(*_args):
                raise AssertionError("parameter preflight dispatched SQL")

            with patch.dict(options, {"server_side_binding": True}):
                connection.close()
                try:
                    connection.ensure_connection()
                    with (
                        db.connections[batched].execute_wrapper(no_sql),
                        patch.object(
                            AESGCMBackend, "encrypt", side_effect=AssertionError("no I/O")
                        ),
                        self.assertRaisesRegex(ValueError, "parameter limit.*batch_size"),
                    ):
                        bulk_update_encrypted(scope, oversized, ["body", "note"])
                    # Two rows × (two CASE binds per field plus WHERE PK) = 10,
                    # but the scope consumes another parameter. Refuse rather
                    # than silently changing the first-wins duplicate behavior.
                    with patch.object(bulk_module, "_MAX_BIND_PARAMS", 10), _native_aes(calls):
                        with (
                            connection.execute_wrapper(no_sql),
                            self.assertRaisesRegex(ValueError, "parameter limit.*batch_size"),
                        ):
                            bulk_update_encrypted(scope, duplicates, ["body", "note"])
                        self.assertEqual(calls, [])
                        with connection.execute_wrapper(capture):
                            self.assertEqual(
                                bulk_update_encrypted(
                                    scope, duplicates, ["body", "note"], batch_size=1
                                ),
                                2,
                            )
                    self.assertEqual(calls, [("batch", 4)])
                    self.assertEqual(parameters, [6, 6])
                finally:
                    connection.close()
            self.assertEqual(self.stock.get(pk=self.one.pk).body, "later")

        def test_staging_bounds_stop_before_provider(self):
            row = Row(pk=self.one.pk, body="first secret")
            yielded = []

            def generate():
                for i in range(10):
                    yielded.append(i)
                    yield row

            with patch.object(bulk_module, "_MAX_CELLS", 2), self.assertRaises(ValueError):
                bulk_update_encrypted(self.qs, generate(), ["body"])
            self.assertEqual(yielded, [0, 1, 2])
            with (
                patch.object(bulk_module, "_MAX_STAGED_BYTES", 35),
                patch.object(
                    AESGCMBackend, "encrypt", side_effect=AssertionError("no provider call")
                ),
                self.assertRaises(ValueError),
            ):
                bulk_update_encrypted(self.qs, [row], ["body"])
            self.assertEqual(self.stock.get(pk=self.one.pk).body, "old")

        def test_async_and_outer_transaction(self):
            async def clear():
                try:
                    return await abulk_update_encrypted(
                        self.qs, [Row(pk=self.one.pk, body=None)], ["body"]
                    )
                finally:
                    await sync_to_async(db.connections.close_all, thread_sensitive=True)()

            self.assertEqual(asyncio.run(clear()), 1)
            self.assertIsNone(self.stock.get(pk=self.one.pk).body)
            with transaction.atomic(using=batched):
                self.assertEqual(
                    bulk_update_encrypted(self.qs, [Row(pk=self.one.pk, body="temp")], ["body"]), 1
                )
                transaction.set_rollback(True, using=batched)
            self.assertIsNone(self.stock.get(pk=self.one.pk).body)

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Contract)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return int(
        result.testsRun == 0
        or bool(result.skipped)
        or bool(result.expectedFailures)
        or not result.wasSuccessful()
    )


def _vault(directory, app, schema, stock, batched, adapters):
    from test_vault_pqc_live import _server

    from django_cryptic_fields.vault import VaultProfile, VaultTransitBackend, close_vault_clients

    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        raise RuntimeError("Strict Vault bulk update witness requires OpenSSL 3.5+.")
    row = _row_model(app)
    binary = Path(os.environ["DCF_TEST_VAULT_BINARY"]).resolve(strict=True)
    work = Path(directory)
    case = unittest.TestCase()
    with _server(binary, work) as (origin, setup), schema(row):
        key = "bulk-update"
        setup("sys/mounts/transit", type="transit")
        setup(f"transit/keys/{key}", type="aes256-gcm96")
        policy = "\n".join(
            f'path "transit/{path}/{key}" {{ capabilities=["{capability}"] }}'
            for path, capability in (("encrypt", "update"), ("decrypt", "update"), ("keys", "read"))
        )
        setup(f"sys/policies/acl/{key}", policy=policy)
        token = setup("auth/token/create", policies=[key], no_default_policy=True).json()["auth"][
            "client_token"
        ]
        audit = work / "bulk-update-audit.jsonl"
        setup("sys/audit/local", type="file", options={"file_path": str(audit)})

        def count(operation):
            if not audit.exists():
                return 0
            return sum(
                entry["type"] == "request"
                and entry["request"]["path"] == f"transit/{operation}/{key}"
                for line in audit.read_text().splitlines()
                if (entry := json.loads(line))
            )

        route = RouteIdentity(EnvelopeSuite.VAULT_TRANSIT, key, 1)
        backend = VaultTransitBackend(
            VaultProfile(address=origin, token=token, ca_bundle=str(work / "ca.pem")), key=key
        )
        _bindings(adapters, backend, route)
        try:
            originals = row.objects.using(stock).bulk_create(
                [row(body="before", note="before") for _ in range(4)]
            )
            started = count("encrypt")
            for i, obj in enumerate(originals):
                obj.body, obj.note = f"scalar body {i}", f"scalar note {i}"
                obj.save(using=stock, update_fields=["body", "note"])
            case.assertEqual(count("encrypt") - started, 8)
            candidate = [
                row(pk=obj.pk, body=f"updated body {i}", note=f"updated note {i}")
                for i, obj in enumerate(originals)
            ]
            started, metadata = count("encrypt"), count("keys")
            batched_rows = row.objects.using(batched)
            case.assertEqual(bulk_update_encrypted(batched_rows, candidate, ["body", "note"]), 4)
            case.assertEqual(count("encrypt") - started, 1)
            case.assertEqual(count("keys") - metadata, 1)
            case.assertEqual(
                list(row.objects.using(stock).order_by("pk").values_list("body", "note")),
                [(item.body, item.note) for item in candidate],
            )
            print(
                "Verified strict Vault bulk update: 8 scalar → 1 batch request; one metadata lookup; stock ORM reads every value."
            )
        finally:
            close_vault_clients()


def load_tests(_loader, _standard_tests, _pattern):
    return unittest.TestSuite()


def _run(mode="postgresql"):
    # Add only test fixtures, not the package source. CI uses an installed wheel with -I.
    sys.path.append(str(Path(__file__).resolve().parent))
    from test_queryset_batch_postgresql import _APP, _BATCH, _STOCK, _configure, _schema

    adapters = {}
    with tempfile.TemporaryDirectory(prefix="dcf-bulk-update-") as directory:
        try:
            if mode not in {"postgresql", "vault"}:
                raise ValueError("Expected postgresql or vault.")
            _configure(directory, adapters, strict=mode == "vault")
            if mode == "vault":
                _vault(directory, _APP, _schema, _STOCK, _BATCH, adapters)
                return 0
            return _postgresql(_APP, _schema, _STOCK, _BATCH, adapters)
        finally:
            if conf.settings.configured:
                db.connections.close_all()


if __name__ == "__main__":
    raise SystemExit(_run(*sys.argv[1:]))
